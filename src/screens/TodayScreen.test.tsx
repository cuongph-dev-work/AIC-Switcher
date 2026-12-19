import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  decideFocusedAlertEffect,
  executeTodayAlertAction,
  isFocusableCandidate,
  isTopModalElement,
  pickModalRestoreTarget,
  registerModalElement,
  submitScheduleDraft,
  unregisterModalElement,
} from "../utils/opsControllers";
import { ScheduleDrawer } from "../components/ScheduleDrawer";
import { TodayScreen } from "./TodayScreen";
import type { AppSnapshot, TodayView } from "../types";

function makeSnapshot(): AppSnapshot {
  return {
    codexAccounts: [
      {
        id: "default-codex",
        name: "Machine Default",
        email: "default.slot@company.vn",
        plan: "Plus",
        isDefault: true,
        order: 1,
        state: "active",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: null,
        quota: {
          fiveHour: { label: "5-hour left", remainingPct: 80, resetAt: "2026-12-17T12:00:00Z" },
          weekly: { label: "Weekly left", remainingPct: 70, resetAt: "2026-12-21T00:00:00Z" },
          antigravityBuckets: null,
          plan: "Plus",
          resetCreditsAvailable: null,
          primeAvailable: false,
          rateLimitedUntil: null,
          updatedAt: "2026-12-17T08:00:00Z",
          error: null,
        },
        lastUsedAt: "2026-12-17T08:00:00Z",
      },
    ],
    antigravityAccounts: [],
    activeAntigravityAccountId: null,
    enabledPoolCount: 1,
    totalCodexCount: 1,
    proxyConfig: {
      bindHost: "127.0.0.1",
      allowLan: false,
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "7f3a",
      extraKeys: [],
    },
    proxyStatus: {
      state: "running",
      baseUrl: "http://127.0.0.1:8783/v1",
      lanBaseUrls: [],
      servingAccountId: "default-codex",
      servingAccountName: "Machine Default",
      error: null,
    },
    settings: {
      autoStartProxy: true,
      autoRefreshCodexOauth: true,
      launchOnStartup: false,
      minimizeToTrayOnClose: true,
    },
    toolSetups: {
      codex: {
        toolId: "codex",
        binaryPath: null,
        defaultConfigDir: null,
        detected: true,
        version: "0.178.0",
        source: "default",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      },
      antigravity: {
        toolId: "antigravity",
        binaryPath: null,
        defaultConfigDir: null,
        detected: false,
        version: null,
        source: "default",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      },
    },
    orphanSummary: { count: 0, totalSizeBytes: 0, totalSizeLabel: "0 B" },
    warnings: [],
    platformCapabilities: {
      os: "windows",
      arch: "x64",
      supportsCodex: true,
      supportsAgyLogin: true,
      supportsAgySwitch: true,
      supportsLaunchAtLogin: true,
      supportsNotifications: true,
      supportsCliUpdate: { codex: true, agy: true },
      usesNativeWindowControls: false,
    },
  };
}

function makeTodayView(overrides?: Partial<TodayView>): TodayView {
  return {
    localDate: "2026-12-17",
    zone: "UTC",
    revision: 3,
    rules: [],
    runs: [],
    upcoming: [],
    slots: [
      {
        accountId: "default-codex",
        serving: true,
        eligible: true,
        reason: null,
        observedAt: "2026-12-17T08:00:00Z",
        fiveHour: { label: "5-hour left", remainingPct: 80, resetAt: "2026-12-17T12:00:00Z" },
        weekly: { label: "Weekly left", remainingPct: 70, resetAt: "2026-12-21T00:00:00Z" },
      },
    ],
    recovery: "idle",
    lastSuccessAt: null,
    recent: [],
    alerts: [],
    storage: "ok",
    ...overrides,
  };
}

describe("TodayScreen (UI-WIN-05)", () => {
  it("renders quota and add-schedule CTA even when schedule rules are empty", () => {
    const html = renderToStaticMarkup(
      <TodayScreen snapshot={makeSnapshot()} initialTodayView={makeTodayView()} />,
    );
    expect(html).toContain('data-testid="today-page"');
    expect(html).toContain('data-testid="today-empty-schedule"');
    expect(html).toContain('data-testid="today-schedule-open-btn"');
    expect(html).not.toContain('data-testid="schedule-add"');
    expect(html).toContain("Mốc reset do provider báo");
    expect(html).toContain("Chưa có dữ liệu");
  });

  it("renders yesterday 23:59 retryable run separately with slot aria-labels without counting it in today runs", () => {
    const view = makeTodayView({
      rules: [
        {
          id: "rule-1",
          accountId: "default-codex",
          enabled: true,
          days: [4],
          time: "23:59",
        },
      ],
      runs: [
        {
          id: "run-yest",
          ruleId: "rule-1",
          accountId: "default-codex",
          dueAt: "2026-12-16T23:59:00Z",
          status: "failed",
          reason: "preflight",
          retryable: true,
          sentAt: null,
          finishedAt: "2026-12-16T23:59:10Z",
        },
        {
          id: "run-unconfirmed",
          ruleId: "rule-1",
          accountId: "default-codex",
          dueAt: "2026-12-17T06:00:00Z",
          status: "unconfirmed",
          reason: "interrupted",
          retryable: false,
          sentAt: "2026-12-17T06:00:02Z",
          finishedAt: "2026-12-17T06:00:12Z",
        },
      ],
    });
    const html = renderToStaticMarkup(
      <TodayScreen snapshot={makeSnapshot()} initialTodayView={view} />,
    );
    expect(html).toContain('data-testid="yesterday-retryable-section"');
    expect(html).toContain("Hôm qua · còn thời gian thử lại");
    expect(html).toContain('data-testid="wake-retry-run-yest"');
    expect(html).toContain("1 lượt trong ngày");
    expect(html).toContain("Chưa xác nhận được, kiểm tra quota");
    expect(html).toContain('data-testid="wake-check-quota-run-unconfirmed"');
    expect(html).toContain('aria-label="Đọc quota cho Machine Default"');
    expect(html).toContain('class="ops-slot-identity"');
    expect(html).toContain('<strong title="Machine Default">Machine Default</strong>');
    expect(html).toContain('data-testid="today-slot-email-default-codex"');
    expect(html).toContain("default.slot@company.vn");
  });

  it("disables schedule edits and wakeup retry when storage is unavailable while keeping Diagnostics enabled", () => {
    const view = makeTodayView({
      storage: "unavailable",
      runs: [
        {
          id: "run-retry",
          ruleId: "rule-1",
          accountId: "default-codex",
          dueAt: "2026-12-17T06:00:00Z",
          status: "failed",
          reason: "preflight",
          retryable: true,
          sentAt: null,
          finishedAt: "2026-12-17T06:00:03Z",
        },
      ],
    });
    const html = renderToStaticMarkup(
      <TodayScreen snapshot={makeSnapshot()} initialTodayView={view} />,
    );
    expect(html).toContain('data-testid="today-storage-unavailable"');
    expect(html).toMatch(/data-testid="today-schedule-open-btn"[^>]*disabled=""/);
    expect(html).toMatch(/data-testid="wake-retry-run-retry"[^>]*disabled=""/);
    expect(html).not.toMatch(/data-testid="today-diagnostics-btn"[^>]*disabled=""/);
  });

  it("renders ScheduleDrawer controls with per-rule testids and timezone notice", () => {
    const view = makeTodayView({
      rules: [
        {
          id: "rule-abc",
          accountId: "default-codex",
          enabled: false,
          days: [1, 3],
          time: "08:30",
        },
      ],
    });
    const html = renderToStaticMarkup(
      <ScheduleDrawer
        todayView={view}
        accounts={makeSnapshot().codexAccounts}
        onSaved={() => undefined}
        onClose={() => undefined}
      />,
    );
    expect(html).toContain('data-testid="schedule-drawer"');
    expect(html).toContain('data-testid="schedule-add"');
    expect(html).toContain('data-testid="schedule-save"');
    expect(html).toContain('data-testid="schedule-edit-rule-abc"');
    expect(html).toContain('data-testid="schedule-remove-rule-abc"');
    expect(html).toContain('data-testid="schedule-enable-rule-abc"');
    expect(html).toContain("không chạy bù");
  });

  it("preserves draft base revision across background refreshes and preserves draft on ERR_CONFLICT", async () => {
    const saveSchedule = vi.fn(async () => {
      throw { code: "ERR_CONFLICT", message: "stale revision" };
    });
    const freshView = makeTodayView({ revision: 5 });
    const getToday = vi.fn(async () => freshView);

    const res = await submitScheduleDraft({
      baseRevision: 3,
      conflictRevision: null,
      draftRules: [
        {
          id: "rule-1",
          accountId: "default-codex",
          enabled: false,
          days: [1, 2],
          time: " 08:30 ",
        },
      ],
      validAccountIds: new Set(["default-codex"]),
      saveSchedule,
      getToday,
    });

    expect(saveSchedule).toHaveBeenCalledWith({
      expectedRevision: 3,
      rules: [
        {
          id: "rule-1",
          accountId: "default-codex",
          enabled: false,
          days: [1, 2],
          time: "08:30",
        },
      ],
    });
    expect(getToday).toHaveBeenCalledTimes(1);
    expect(res).toEqual({
      status: "conflict",
      message: "Dữ liệu đã thay đổi hoặc tác vụ đang chạy.",
      freshToday: freshView,
    });

    const exactMatchErr = await submitScheduleDraft({
      baseRevision: 3,
      conflictRevision: null,
      draftRules: [
        {
          id: "rule-1",
          accountId: "default-codex",
          enabled: false,
          days: [1],
          time: "08:00",
        },
        {
          id: "rule-10",
          accountId: "default-codex",
          enabled: false,
          days: [],
          time: "09:00",
        },
      ],
      validAccountIds: new Set(["default-codex"]),
      saveSchedule,
      getToday,
    });
    expect(exactMatchErr).toMatchObject({
      status: "validation_error",
      ruleId: "rule-10",
    });
  });

  it("re-verifies live alert and run state on click (00:03 retryable vs 00:04 expired)", async () => {
    const liveView = makeTodayView({
      alerts: [
        {
          id: "a-retry",
          kind: "wake_failed",
          accountId: "default-codex",
          runId: "r-1",
          action: "retry",
        },
      ],
      runs: [
        {
          id: "r-1",
          ruleId: "rule-1",
          accountId: "default-codex",
          dueAt: "2026-12-16T23:59:00Z",
          status: "failed",
          reason: "preflight",
          retryable: false,
          sentAt: null,
          finishedAt: "2026-12-17T00:04:01Z",
        },
      ],
    });

    const outcome = await executeTodayAlertAction({
      alertId: "a-retry",
      fetchLatestToday: async () => liveView,
      hasCodexAccount: () => true,
    });
    expect(outcome).toMatchObject({ type: "run_detail" });

    const missing = await executeTodayAlertAction({
      alertId: "a-gone",
      fetchLatestToday: async () => liveView,
      hasCodexAccount: () => true,
    });
    expect(missing?.type).toBe("expired");
  });

  it("restricts Escape/Tab handling to topmost stacked modal and falls back focus safely", () => {
    const stack: string[] = [];
    registerModalElement(stack, "drawer");
    registerModalElement(stack, "confirm-dialog");
    expect(isTopModalElement(stack, "drawer")).toBe(false);
    expect(isTopModalElement(stack, "confirm-dialog")).toBe(true);

    unregisterModalElement(stack, "confirm-dialog");
    expect(isTopModalElement(stack, "drawer")).toBe(true);

    const disabledTrigger = { id: "trigger", isConnected: true, disabled: true };
    const disabledRefresh = { id: "refresh", isConnected: true, disabled: true };
    const disconnectedNode = { id: "gone", isConnected: false, disabled: false };
    const bodyNode = { id: "body", isConnected: true, disabled: false, isBodyOrRoot: true };
    const rootNode = { id: "root", isConnected: true, disabled: false };

    expect(isFocusableCandidate(disabledTrigger)).toBe(false);
    expect(isFocusableCandidate(disconnectedNode)).toBe(false);
    expect(isFocusableCandidate(bodyNode)).toBe(false);
    expect(isFocusableCandidate(rootNode)).toBe(true);

    const restored = pickModalRestoreTarget(
      [disabledTrigger, disabledRefresh, disconnectedNode, bodyNode, rootNode],
      isFocusableCandidate,
    );
    expect(restored?.id).toBe("root");
  });

  it("defers focusedAlertId consumption while refreshTick is stale or modals are open", () => {
    const oldView = { alerts: [] };
    const freshWithAlert = {
      alerts: [
        {
          id: "alert-new",
          kind: "wake_failed" as const,
          accountId: "default-codex",
          runId: "r-new",
          action: "retry" as const,
        },
      ],
    };

    // Stale todayView with pending refreshTick MUST wait instead of dropping focusedAlertId
    expect(
      decideFocusedAlertEffect({
        focusedAlertId: "alert-new",
        consumedAlertId: null,
        hasBlockingModal: false,
        todayView: oldView,
        appliedRefreshTick: 0,
        requiredRefreshTick: 1,
      }),
    ).toBe("wait");

    // External or child modal open defers focus without consuming
    expect(
      decideFocusedAlertEffect({
        focusedAlertId: "alert-new",
        consumedAlertId: null,
        hasBlockingModal: true,
        todayView: freshWithAlert,
        appliedRefreshTick: 1,
        requiredRefreshTick: 1,
      }),
    ).toBe("wait");

    // Fresh view containing the alert focuses it
    expect(
      decideFocusedAlertEffect({
        focusedAlertId: "alert-new",
        consumedAlertId: null,
        hasBlockingModal: false,
        todayView: freshWithAlert,
        appliedRefreshTick: 1,
        requiredRefreshTick: 1,
      }),
    ).toBe("focus");

    // Only once refreshed view confirms absence does it consume
    expect(
      decideFocusedAlertEffect({
        focusedAlertId: "alert-gone",
        consumedAlertId: null,
        hasBlockingModal: false,
        todayView: oldView,
        appliedRefreshTick: 1,
        requiredRefreshTick: 1,
      }),
    ).toBe("consume_missing");
  });

  it("renders fail-closed unauthorized banner and disables diagnostics, schedule, and refresh when opsUnauthorized is true", () => {
    const html = renderToStaticMarkup(
      <TodayScreen snapshot={makeSnapshot()} opsUnauthorized={true} />,
    );
    expect(html).toContain('data-testid="today-error-banner"');
    expect(html).toContain("Cửa sổ này không được phép.");
    expect(html).not.toContain('aria-busy="true"');
    expect(html).toContain('data-testid="today-diagnostics-btn" disabled=""');
    expect(html).toContain('data-testid="today-schedule-open-btn" disabled=""');
    expect(html).toContain('data-testid="today-refresh" disabled=""');
  });
});
