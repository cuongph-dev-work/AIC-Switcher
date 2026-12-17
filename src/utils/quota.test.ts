import { describe, expect, it } from "vitest";
import type { AntigravityAccount, CodexAccount, ProxyStatus } from "../types";
import {
  agyFiveHourTone,
  agyWeeklyTone,
  canPrimeNow,
  codexFiveHourTone,
  codexWeeklyTone,
  formatQuotaTooltip,
  formatCompactResetCountdown,
  formatRelativeTime,
  formatRemainingPct,
  formatResetCountdown,
  getAgyBucket,
  getAgyRowStatus,
  getCodexClockTickIntervalMs,
  getCodexRowStatus,
  sortAntigravityAccounts,
} from "./quota";

function makeCodexAccount(overrides: Partial<CodexAccount> = {}): CodexAccount {
  return {
    id: "cdx_1",
    name: "Work Slot",
    email: "work@example.com",
    plan: "Plus",
    isDefault: false,
    order: 1,
    state: "idle",
    runtimeState: "available",
    cooldownUntil: null,
    poolEnabled: true,
    weeklyLock: null,
    quota: {
      fiveHour: { label: "5-hour left", remainingPct: 80, resetAt: "2026-12-16T12:00:00Z" },
      weekly: { label: "Weekly left", remainingPct: 60, resetAt: "2026-12-20T00:00:00Z" },
      antigravityBuckets: null,
      plan: "Plus",
      resetCreditsAvailable: null,
      primeAvailable: false,
      rateLimitedUntil: null,
      updatedAt: "2026-12-16T05:00:00Z",
      error: null,
    },
    lastUsedAt: null,
    ...overrides,
  };
}

function makeAgyAccount(overrides: Partial<AntigravityAccount> = {}): AntigravityAccount {
  return {
    id: "agy_11111111",
    email: "user@example.com",
    name: "User",
    initials: "US",
    plan: "Pro",
    state: "idle",
    quota: null,
    lastUsedAt: null,
    ...overrides,
  };
}

describe("quota tone & null boundary evaluation", () => {
  it("handles null remainingPct before <= comparisons for all quota scales", () => {
    const c5 = codexFiveHourTone(null, 5, false, false);
    expect(c5.tone).toBe("empty");
    expect(c5.fillColor).toBe("#EAECEF");
    expect(c5.textColor).toBe("#5B6472");
    expect(c5.label).toBe("—");

    // Even when quota has an error, null remainingPct stays "—" (not "~—")
    const c5Err = codexFiveHourTone(null, 5, false, true);
    expect(c5Err.label).toBe("—");
    expect(c5Err.fillColor).toBe("#EAECEF");

    const cw = codexWeeklyTone(null, { enabled: true, remainingThreshold: 20, locked: false }, true);
    expect(cw.tone).toBe("empty");
    expect(cw.fillColor).toBe("#EAECEF");
    expect(cw.label).toBe("—");

    const a5 = agyFiveHourTone(null, false);
    expect(a5.tone).toBe("empty");
    expect(a5.fillColor).toBe("#EAECEF");
    expect(a5.label).toBe("—");

    const aw = agyWeeklyTone(null, false);
    expect(aw.tone).toBe("empty");
    expect(aw.fillColor).toBe("#EAECEF");
    expect(aw.label).toBe("—");
  });

  it("formats cached numbers with ~ prefix and rounded integer %", () => {
    expect(formatRemainingPct(36.4, false)).toBe("36%");
    expect(formatRemainingPct(36.4, true)).toBe("~36%");
    expect(formatRemainingPct(0, false)).toBe("0%");
    expect(formatRemainingPct(undefined, true)).toBe("—");
  });

  it("evaluates Codex 5-hour boundaries (locked > null > <= failover > <= 20 > safe)", () => {
    expect(codexFiveHourTone(85, 5, true, false)).toMatchObject({
      tone: "locked",
      fillColor: "#9AA3B0",
      label: "85%",
    });
    expect(codexFiveHourTone(5.0, 5, false, false)).toMatchObject({
      tone: "critical",
      fillColor: "#DC2626",
      textColor: "#C53030",
    });
    expect(codexFiveHourTone(5.1, 5, false, false)).toMatchObject({
      tone: "amber",
      fillColor: "#C2610C",
      textColor: "#B45309",
    });
    expect(codexFiveHourTone(20.0, 5, false, false)).toMatchObject({
      tone: "amber",
      fillColor: "#C2610C",
    });
    expect(codexFiveHourTone(20.1, 5, false, false)).toMatchObject({
      tone: "safe",
      fillColor: "#148568",
      textColor: "#121519",
    });
    expect(codexFiveHourTone(10.0, 10, false, false)).toMatchObject({
      tone: "critical",
      fillColor: "#DC2626",
    });
    expect(codexFiveHourTone(0.0, 0, false, false)).toMatchObject({
      tone: "critical",
      fillColor: "#DC2626",
    });
  });

  it("evaluates Codex Weekly warning cutoff = max(remainingThreshold, 20.0) when enabled", () => {
    expect(
      codexWeeklyTone(25.0, { enabled: true, remainingThreshold: 30, locked: false }),
    ).toMatchObject({
      tone: "amber",
      fillColor: "#C2610C",
      textColor: "#B45309",
    });
    expect(
      codexWeeklyTone(30.1, { enabled: true, remainingThreshold: 30, locked: false }),
    ).toMatchObject({
      tone: "slate",
      fillColor: "#4E5763",
      textColor: "#121519",
    });
    expect(
      codexWeeklyTone(15.0, { enabled: true, remainingThreshold: 10, locked: false }),
    ).toMatchObject({
      tone: "amber",
      fillColor: "#C2610C",
    });
    expect(
      codexWeeklyTone(20.1, { enabled: false, remainingThreshold: 40, locked: false }),
    ).toMatchObject({
      tone: "slate",
      fillColor: "#4E5763",
    });
  });

  it("evaluates Antigravity 5-hour (5.0 / 20.0) and Weekly (20.0) boundaries", () => {
    expect(agyFiveHourTone(5.0)).toMatchObject({ tone: "critical", fillColor: "#DC2626" });
    expect(agyFiveHourTone(5.1)).toMatchObject({ tone: "amber", fillColor: "#C2610C" });
    expect(agyFiveHourTone(20.0)).toMatchObject({ tone: "amber", fillColor: "#C2610C" });
    expect(agyFiveHourTone(20.1)).toMatchObject({ tone: "safe", fillColor: "#148568" });

    expect(agyWeeklyTone(20.0)).toMatchObject({ tone: "amber", fillColor: "#C2610C" });
    expect(agyWeeklyTone(20.1)).toMatchObject({
      tone: "slate",
      fillColor: "#4E5763",
      textColor: "#2A303A",
    });
  });
});

describe("getCodexRowStatus 8-level priority order", () => {
  const cfg = { failoverRemainingPct: 5 as const };
  const nowMs = Date.parse("2026-12-16T05:00:00Z");

  it("enforces exact priority 1..8 across overlapping flags", () => {
    const runningStatus: Pick<ProxyStatus, "state" | "servingAccountId"> = {
      state: "running",
      servingAccountId: "cdx_1",
    };

    // Level 1: needs-login overrides weeklyLock, coolingDown, serving
    const lvl1 = makeCodexAccount({
      state: "needs-login",
      weeklyLock: { enabled: true, remainingThreshold: 20, locked: true },
      runtimeState: "coolingDown",
      cooldownUntil: "2026-12-16T05:01:00Z",
    });
    expect(getCodexRowStatus(lvl1, cfg, runningStatus, nowMs)).toMatchObject({
      level: 1,
      kind: "needs-login",
      label: "Needs login",
      poolDisabled: true,
      trayGlyph: "alert-red",
    });

    // Level 2: weeklyLock.locked overrides coolingDown, errored, serving
    const lvl2 = makeCodexAccount({
      weeklyLock: { enabled: true, remainingThreshold: 25, locked: true },
      runtimeState: "coolingDown",
    });
    expect(getCodexRowStatus(lvl2, cfg, runningStatus, nowMs)).toMatchObject({
      level: 2,
      kind: "weekly-lock",
      label: "Weekly lock ≤ 25%",
      poolDisabled: true,
      trayGlyph: "lock",
    });

    // Level 3: coolingDown overrides errored, exhausted, serving
    const lvl3 = makeCodexAccount({
      runtimeState: "coolingDown",
      cooldownUntil: "2026-12-16T05:00:45Z",
      state: "exhausted",
    });
    expect(getCodexRowStatus(lvl3, cfg, runningStatus, nowMs)).toMatchObject({
      level: 3,
      kind: "cooling-down",
      label: "Cooling 45s",
      poolDisabled: false,
      trayGlyph: "dot-amber",
    });
    expect(getCodexRowStatus(lvl3, cfg, runningStatus, Number.NaN)).toMatchObject({
      level: 3,
      kind: "cooling-down",
      label: "Cooling 60s",
    });
    expect(
      getCodexRowStatus(lvl3, cfg, runningStatus, Number.POSITIVE_INFINITY),
    ).toMatchObject({
      level: 3,
      kind: "cooling-down",
      label: "Cooling 60s",
    });

    // Level 4: errored overrides exhausted, serving
    const lvl4 = makeCodexAccount({
      runtimeState: "errored",
      state: "exhausted",
    });
    expect(getCodexRowStatus(lvl4, cfg, runningStatus, nowMs)).toMatchObject({
      level: 4,
      kind: "errored",
      label: "Temporary error",
      trayGlyph: "alert-amber",
    });

    // Level 5: exhausted or fiveHour <= failoverRemainingPct overrides serving
    const lvl5 = makeCodexAccount({
      state: "idle",
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 4.5, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 70, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: null,
        primeAvailable: false,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(getCodexRowStatus(lvl5, cfg, runningStatus, nowMs)).toMatchObject({
      level: 5,
      kind: "exhausted",
      label: "Below threshold",
      trayGlyph: "dot-red",
    });

    // Level 5b: state === "exhausted" with weekly === 0 while fiveHour > failoverRemainingPct
    const lvl5WeeklyExhausted = makeCodexAccount({
      state: "exhausted",
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 80, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 0, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: null,
        primeAvailable: false,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(getCodexRowStatus(lvl5WeeklyExhausted, cfg, runningStatus, nowMs)).toMatchObject({
      level: 5,
      kind: "exhausted",
      label: "Exhausted",
      trayGlyph: "dot-red",
    });

    // Level 5c: state === "idle" with fiveHour === 0
    const lvl5FiveHourZero = makeCodexAccount({
      state: "idle",
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 0, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 70, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: null,
        primeAvailable: false,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(getCodexRowStatus(lvl5FiveHourZero, cfg, runningStatus, nowMs)).toMatchObject({
      level: 5,
      kind: "exhausted",
      label: "Exhausted",
      trayGlyph: "dot-red",
    });

    // Level 6: serving live traffic only when proxyStatus.state === "running"
    const lvl6 = makeCodexAccount();
    expect(getCodexRowStatus(lvl6, cfg, runningStatus, nowMs)).toMatchObject({
      level: 6,
      kind: "serving",
      label: "✓ Serving live traffic",
      trayGlyph: "check-green",
    });

    expect(
      getCodexRowStatus(
        lvl6,
        cfg,
        { state: "stopped", servingAccountId: "cdx_1" },
        nowMs,
      ),
    ).toMatchObject({
      level: 8,
      kind: "ready",
      label: "Ready",
      trayGlyph: "dot-gray",
    });

    expect(
      getCodexRowStatus(
        lvl6,
        cfg,
        { state: "errored", servingAccountId: "cdx_1" },
        nowMs,
      ),
    ).toMatchObject({
      level: 8,
      kind: "ready",
      label: "Ready",
      trayGlyph: "dot-gray",
    });

    // Level 7: paused from pool
    const stoppedStatus: Pick<ProxyStatus, "state" | "servingAccountId"> = {
      state: "stopped",
      servingAccountId: null,
    };
    const lvl7 = makeCodexAccount({ poolEnabled: false });
    expect(getCodexRowStatus(lvl7, cfg, stoppedStatus, nowMs)).toMatchObject({
      level: 7,
      kind: "paused",
      label: "Paused from pool",
      poolDisabled: false,
      trayGlyph: "dot-gray",
    });

    // Level 8: Standby separated into independent conditions: (a) fiveHour === 100 alone, (b) resetCreditsAvailable > 0 alone
    const lvl8StandbyFullWindowOnly = makeCodexAccount({
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 100, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 90, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: null,
        primeAvailable: true,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(
      getCodexRowStatus(lvl8StandbyFullWindowOnly, cfg, stoppedStatus, nowMs),
    ).toMatchObject({
      level: 8,
      kind: "standby",
      label: "Standby",
      resetCreditsCount: undefined,
      trayGlyph: "dot-gray",
    });

    const lvl8StandbyCreditsOnly = makeCodexAccount({
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 60, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 90, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: 2,
        primeAvailable: false,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(
      getCodexRowStatus(lvl8StandbyCreditsOnly, cfg, stoppedStatus, nowMs),
    ).toMatchObject({
      level: 8,
      kind: "standby",
      label: "Standby",
      resetCreditsCount: 2,
      trayGlyph: "dot-gray",
    });

    const lvl8Ready = makeCodexAccount();
    expect(getCodexRowStatus(lvl8Ready, cfg, stoppedStatus, nowMs)).toMatchObject({
      level: 8,
      kind: "ready",
      label: "Ready",
      trayGlyph: "dot-gray",
    });
  });

  it("computes canPrimeNow strictly per UI-WIN-01 rules", () => {
    const proxy = { servingAccountId: "cdx_serving" };
    const primeable = makeCodexAccount({
      id: "cdx_2",
      quota: {
        fiveHour: { label: "5-hour left", remainingPct: 100, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 80, resetAt: null },
        antigravityBuckets: null,
        plan: null,
        resetCreditsAvailable: null,
        primeAvailable: true,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(canPrimeNow(primeable, proxy)).toBe(true);
    expect(canPrimeNow(primeable, { servingAccountId: "cdx_2" })).toBe(false);
    expect(canPrimeNow({ ...primeable, state: "needs-login" }, proxy)).toBe(false);
    expect(
      canPrimeNow(
        { ...primeable, weeklyLock: { enabled: true, remainingThreshold: 20, locked: true } },
        proxy,
      ),
    ).toBe(false);
  });

  it("sorts Antigravity accounts by lastUsedAt descending with null at the end ordered by email", () => {
    const a = makeAgyAccount({ id: "agy_1", email: "zeta@example.com", lastUsedAt: null });
    const b = makeAgyAccount({
      id: "agy_2",
      email: "mid@example.com",
      lastUsedAt: "2026-12-16T04:00:00Z",
    });
    const c = makeAgyAccount({ id: "agy_3", email: "alpha@example.com", lastUsedAt: null });
    const d = makeAgyAccount({
      id: "agy_4",
      email: "recent@example.com",
      lastUsedAt: "2026-12-16T05:00:00Z",
    });

    const sorted = sortAntigravityAccounts([a, b, c, d]);
    expect(sorted.map((x) => x.id)).toEqual(["agy_4", "agy_2", "agy_3", "agy_1"]);
  });

  it("prioritizes needs-login over active Antigravity account id", () => {
    expect(
      getAgyRowStatus(makeAgyAccount({ id: "agy_1", state: "needs-login" }), "agy_1"),
    ).toBe("needs-login");
    expect(
      getAgyRowStatus(makeAgyAccount({ id: "agy_1", state: "active" }), "agy_1"),
    ).toBe("active");
    expect(
      getAgyRowStatus(makeAgyAccount({ id: "agy_2", state: "idle" }), "agy_1"),
    ).toBe("idle");
  });

  it("formats tooltips (with redaction), countdowns, relative times, and extracts Antigravity bucket groups", () => {
    const now = Date.parse("2026-12-16T05:00:00Z");
    expect(
      formatQuotaTooltip(
        { label: "5-hour left", remainingPct: 36.42, resetAt: null },
        "HTTP 502 Bearer secret.token",
      ),
    ).toBe("36.4% remaining · Cached (HTTP 502 Bearer [REDACTED])");

    expect(formatResetCountdown("2026-12-18T08:30:00Z", now)).toBe("Resets in 2d 3h");
    expect(formatResetCountdown("2026-12-16T07:15:00Z", now)).toBe("Resets in 2h 15m");
    expect(formatResetCountdown("2026-12-16T05:25:00Z", now)).toBe("Resets in 25m");
    expect(formatResetCountdown("2026-12-16T05:00:20Z", now)).toBe("Resets in 1m");
    expect(formatResetCountdown("2026-12-16T04:59:00Z", now)).toBe("Resetting soon");
    expect(formatResetCountdown("invalid-date", now)).toBe("—");
    expect(formatResetCountdown(null, now)).toBe("—");

    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 68, resetAt: "2026-12-18T08:30:00Z" },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("2d 3h");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 68, resetAt: "2026-12-16T07:15:00Z" },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("2h 15m");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 68, resetAt: "2026-12-16T05:00:20Z" },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("1m");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 68, resetAt: "2026-12-16T04:59:00Z" },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("Soon");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 100, resetAt: null },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("Idle");
    expect(
      formatCompactResetCountdown(
        { label: "Weekly left", remainingPct: 100, resetAt: null },
        { showIdleWhenFull: false, nowMs: now },
      ),
    ).toBe("—");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 100, resetAt: "2026-12-16T07:15:00Z" },
        { showIdleWhenFull: true, nowMs: Number.NaN },
      ),
    ).toBe("—");
    expect(
      formatCompactResetCountdown(
        { label: "5-hour left", remainingPct: 100, resetAt: "invalid-date" },
        { showIdleWhenFull: true, nowMs: now },
      ),
    ).toBe("—");

    expect(getCodexClockTickIntervalMs(0, false)).toBeNull();
    expect(getCodexClockTickIntervalMs(Number.NaN, false)).toBeNull();
    expect(getCodexClockTickIntervalMs(2, false)).toBe(60_000);
    expect(getCodexClockTickIntervalMs(2, true)).toBe(1000);

    expect(formatRelativeTime("2026-12-16T04:59:30Z", now)).toBe("Just now");
    expect(formatRelativeTime("2026-12-16T04:55:00Z", now)).toBe("5m ago");
    expect(formatRelativeTime("2026-12-16T02:00:00Z", now)).toBe("3h ago");
    expect(formatRelativeTime("2026-12-13T05:00:00Z", now)).toBe("3d ago");
    expect(formatRelativeTime("invalid-date", now)).toBe("Never");
    expect(formatRelativeTime(null, now)).toBe("Never");
    expect(formatRelativeTime("2026-12-16T04:59:30Z", Number.NaN)).toBe("Never");
    expect(formatRelativeTime("2026-12-16T04:59:30Z", Number.POSITIVE_INFINITY)).toBe("Never");

    const acc = makeAgyAccount({
      quota: {
        fiveHour: { label: "5h", remainingPct: 50, resetAt: null },
        weekly: { label: "weekly", remainingPct: 70, resetAt: null },
        antigravityBuckets: [
          {
            group: "gemini",
            title: "Gemini models",
            subtitle: "Gemini 2.5 Pro",
            fiveHour: { label: "5h", remainingPct: 80, resetAt: null },
            weekly: { label: "weekly", remainingPct: 90, resetAt: null },
          },
        ],
        plan: "Pro",
        resetCreditsAvailable: null,
        primeAvailable: null,
        rateLimitedUntil: null,
        updatedAt: null,
        error: null,
      },
    });
    expect(getAgyBucket(acc, "gemini")?.title).toBe("Gemini models");
    expect(getAgyBucket(acc, "claude_gpt")).toBeNull();
  });
});
