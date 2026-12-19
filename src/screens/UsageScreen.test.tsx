import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { SwitchDetailModal } from "../components/SwitchDetailModal";
import type { AppSnapshot, ExportView, SwitchDetail, UsageGroup, UsageView } from "../types";
import {
  computePostClearFilters,
  decideUsageAutoFetch,
  executeClearTelemetryFlow,
  mergeObservedModels,
  mergePaginatedSwitches,
  querySelectorSafe,
  resolveWindowRole,
} from "../utils/opsControllers";
import { formatUtcBucketAxisLabel, isDailyUtcBucketSeries } from "../utils/opsFormat";
import { UsageScreen } from "./UsageScreen";

function makeSnapshot(): AppSnapshot {
  return {
    codexAccounts: [
      {
        id: "cdx_slot_a",
        name: "Slot Alpha",
        email: "alpha.slot@company.vn",
        plan: "Plus",
        isDefault: true,
        order: 1,
        state: "active",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: null,
        quota: null,
        lastUsedAt: null,
      },
      {
        id: "cdx_slot_b",
        name: "Slot Beta",
        email: "beta.slot@company.vn",
        plan: "Pro",
        isDefault: false,
        order: 2,
        state: "idle",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: null,
        quota: null,
        lastUsedAt: null,
      },
    ],
    antigravityAccounts: [],
    activeAntigravityAccountId: null,
    enabledPoolCount: 2,
    totalCodexCount: 2,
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
      servingAccountId: "cdx_slot_a",
      servingAccountName: "Slot Alpha",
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

function makePlanSampleUsageView(): UsageView {
  const stats = {
    requests: 2,
    successes: 2,
    errors: 0,
    cancelled: 0,
    attempts: 3,
    retries: 1,
    failovers: 0,
    input: 110,
    output: 50,
    cached: 90,
    uncached: 20,
    hitPct: (90 / 110) * 100,
    missPct: (20 / 110) * 100,
    requestsWithHitPct: 50,
    p50Input: 10,
    p95Input: 100,
    p50TtftMs: 120,
    p95DurationMs: 900,
    coverage: {
      inputN: 2,
      outputN: 2,
      pairedN: 2,
      hitRequestDenom: 2,
      promptN: 2,
      ttftN: 2,
      durationN: 2,
    },
  };
  return {
    summary: stats,
    buckets: [{ start: "2026-12-17T08:00:00Z", end: "2026-12-17T09:00:00Z", stats }],
    bySlot: [
      { key: "cdx_slot_a", stats },
      { key: "cdx_deleted_99", stats },
    ],
    byModel: [{ key: "gpt-5.3-codex", stats }],
    switches: [
      {
        id: "sw-1",
        at: "2026-12-17T08:15:00Z",
        kind: "session",
        fromSlot: "cdx_slot_a",
        toSlot: "cdx_deleted_99",
        reason: "quota_threshold",
        model: "gpt-5.3-codex",
        beforeId: "req-1",
        afterId: "req-2",
      },
    ],
    nextOffset: 50,
    storage: "ok",
  };
}

describe("UsageScreen & SwitchDetailModal (UI-WIN-07)", () => {
  it("renders plan 2.5 totals (90/110 hit = 81.8%, 20/110 miss = 18.2%), deleted slots as Slot đã xóa, and UTC chart ticks", () => {
    const view = makePlanSampleUsageView();
    const html = renderToStaticMarkup(
      <UsageScreen snapshot={makeSnapshot()} initialUsageView={view} />,
    );
    expect(html).toContain('data-testid="usage-page"');
    expect(html).toContain('data-testid="usage-scope-note"');
    expect(html).not.toContain("từ ngày 01");
    expect(html).toContain("81.8%");
    expect(html).toContain("18.2%");
    expect(html).toContain("110 / 90 / 20");
    expect(html).toContain("Slot đã xóa");
    expect(html).toContain('data-testid="usage-more"');
    expect(html).toContain('data-testid="usage-switch-sw-1"');

    expect(html).toContain('width="320"');
    expect(html).toContain('height="168"');
    expect(html).toContain(">08:00<");

    const multiDayView: UsageView = {
      ...view,
      buckets: [
        {
          start: "2026-12-16T00:00:00Z",
          end: "2026-12-17T00:00:00Z",
          stats: view.summary,
        },
        {
          start: "2026-12-17T00:00:00Z",
          end: "2026-12-18T00:00:00Z",
          stats: view.summary,
        },
      ],
    };
    const multiDayHtml = renderToStaticMarkup(
      <UsageScreen snapshot={makeSnapshot()} initialUsageView={multiDayView} />,
    );
    expect(multiDayHtml).toContain(">16/12<");
    expect(multiDayHtml).toContain(">17/12<");
  });

  it("renders missing metrics as em dash while genuine zero remains 0", () => {
    const emptyMissingView: UsageView = {
      summary: {
        requests: 0,
        successes: 0,
        errors: 0,
        cancelled: 0,
        attempts: 0,
        retries: 0,
        failovers: 0,
        input: null,
        output: null,
        cached: null,
        uncached: null,
        hitPct: null,
        missPct: null,
        requestsWithHitPct: null,
        p50Input: null,
        p95Input: null,
        p50TtftMs: null,
        p95DurationMs: null,
        coverage: {
          inputN: 0,
          outputN: 0,
          pairedN: 0,
          hitRequestDenom: 0,
          promptN: 0,
          ttftN: 0,
          durationN: 0,
        },
      },
      buckets: [],
      bySlot: [],
      byModel: [],
      switches: [],
      nextOffset: null,
      storage: "ok",
    };
    const html = renderToStaticMarkup(
      <UsageScreen snapshot={makeSnapshot()} initialUsageView={emptyMissingView} />,
    );
    expect(html).toContain('data-testid="usage-empty-state"');
    expect(html).toContain("Chưa có dữ liệu");
    expect(html).toContain('data-testid="usage-kpi-requests">0<');
    expect(html).toContain('data-testid="usage-kpi-tokens">— / — / —<');
    expect(html).toContain('data-testid="usage-kpi-hit">— / —<');
  });

  it("renders plan 2.6 SwitchDetailModal deltas (+7,000 uncached, -60.0 pp) without attributing cause", () => {
    const detail: SwitchDetail = {
      event: {
        id: "sw-26",
        at: "2026-12-17T08:15:00Z",
        kind: "session",
        fromSlot: "cdx_slot_a",
        toSlot: "cdx_slot_b",
        reason: "quota_threshold",
        model: "gpt-5.3-codex",
        beforeId: "req-1",
        afterId: "req-2",
      },
      before: {
        at: "2026-12-17T08:14:00Z",
        accountId: "cdx_slot_a",
        input: 10_000,
        cached: 8_000,
        uncached: 2_000,
        hitPct: 80.0,
        ttftMs: 220,
        durationMs: 1100,
        fiveHour: { label: "5-hour left", remainingPct: 4.0, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 60.0, resetAt: null },
        observedAt: "2026-12-17T08:13:00Z",
      },
      after: {
        at: "2026-12-17T08:15:00Z",
        accountId: "cdx_slot_b",
        input: 11_000,
        cached: 2_000,
        uncached: 9_000,
        hitPct: 20.0,
        ttftMs: 350,
        durationMs: 1450,
        fiveHour: { label: "5-hour left", remainingPct: 99.0, resetAt: null },
        weekly: { label: "Weekly left", remainingPct: 85.0, resetAt: null },
        observedAt: "2026-12-17T08:14:30Z",
      },
      deltaUncached: 7_000,
      deltaHitPp: -60.0,
      reason: null,
    };

    const html = renderToStaticMarkup(
      <SwitchDetailModal
        switchId="sw-26"
        accounts={makeSnapshot().codexAccounts}
        initialDetail={detail}
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("Chênh lệch quan sát được");
    expect(html).toContain("+7,000");
    expect(html).toContain("-60.0 pp");
    expect(html).toContain("10,000");
    expect(html).toContain("8,000");
    expect(html).toContain("11,000");
    expect(html).toContain("2,000");
  });

  it("explains serving_only switches and supports anonymized export modal preview", () => {
    const servingDetail: SwitchDetail = {
      event: {
        id: "sw-serv",
        at: "2026-12-17T08:00:00Z",
        kind: "serving",
        fromSlot: "cdx_slot_a",
        toSlot: "cdx_slot_b",
        reason: "rate_limit_429",
        model: null,
        beforeId: null,
        afterId: null,
      },
      before: null,
      after: null,
      deltaUncached: null,
      deltaHitPp: null,
      reason: "serving_only",
    };
    const detailHtml = renderToStaticMarkup(
      <SwitchDetailModal
        switchId="sw-serv"
        accounts={makeSnapshot().codexAccounts}
        initialDetail={servingDetail}
        onClose={() => undefined}
      />,
    );
    expect(detailHtml).toContain('data-testid="switch-detail-reason"');
    expect(detailHtml).toContain("chưa có cặp request thành công");

    const exportView: ExportView = {
      version: 1,
      from: "2026-12-17T00:00:00Z",
      to: "2026-12-17T10:00:00Z",
      summary: makePlanSampleUsageView().summary,
      buckets: [],
      bySlot: [{ key: "Slot 1", stats: makePlanSampleUsageView().summary }],
      byModel: [{ key: "gpt-5.3-codex", stats: makePlanSampleUsageView().summary }],
      storage: "ok",
    };
    const exportHtml = renderToStaticMarkup(
      <UsageScreen
        snapshot={makeSnapshot()}
        initialUsageView={makePlanSampleUsageView()}
        initialExportView={exportView}
      />,
    );
    const textareaMatch = exportHtml.match(
      /<textarea[^>]*data-testid="usage-export-json"[^>]*>([\s\S]*?)<\/textarea>/,
    );
    expect(exportHtml).toContain('data-testid="usage-export-modal"');
    expect(exportHtml).toContain("alpha.slot@company.vn");
    expect(textareaMatch?.[1] ?? "").toContain("Slot 1");
    expect(textareaMatch?.[1] ?? "").not.toContain("Slot Alpha");
    expect(textareaMatch?.[1] ?? "").not.toContain("cdx_slot_a");
    expect(textareaMatch?.[1] ?? "").not.toContain("alpha.slot@company.vn");
    expect(textareaMatch?.[1] ?? "").not.toContain("beta.slot@company.vn");
  });

  it("keeps observedModels referentially stable, deduplicates paginated switches, and resets stale filters after clear", () => {
    const baseModels = ["gpt-5.3-codex"] as const;
    const sampleGroups: UsageGroup[] = [
      { key: "gpt-5.3-codex", stats: makePlanSampleUsageView().summary },
      { key: "unknown", stats: makePlanSampleUsageView().summary },
    ];
    expect(mergeObservedModels(baseModels, sampleGroups)).toBe(baseModels);
    expect(
      mergeObservedModels(baseModels, [
        ...sampleGroups,
        { key: "o4-mini", stats: makePlanSampleUsageView().summary },
      ]),
    ).toEqual(["gpt-5.3-codex", "o4-mini"]);

    const switches = makePlanSampleUsageView().switches;
    const merged = mergePaginatedSwitches(switches, [
      ...switches,
      { ...switches[0]!, id: "sw-2" },
    ]);
    expect(merged.map((s) => s.id)).toEqual(["sw-1", "sw-2"]);

    const validSet = new Set(["cdx_slot_a", "cdx_slot_b"]);
    expect(computePostClearFilters("cdx_deleted_99", validSet)).toEqual({
      modelFilter: "",
      accountFilter: "",
    });
    expect(computePostClearFilters("cdx_slot_a", validSet)).toEqual({
      modelFilter: "",
      accountFilter: "cdx_slot_a",
    });
  });

  it("holds clear lock until post-clear reload finishes, resets invalid custom range, and fails closed on ERR_UNAUTHORIZED", async () => {
    const trace: string[] = [];
    let lockHeld = false;
    let resolveReload!: () => void;
    const reloadGate = new Promise<void>((resolve) => {
      resolveReload = resolve;
    });

    const pending = executeClearTelemetryFlow({
      currentAccountFilter: "cdx_slot_a",
      validAccountIds: new Set(["cdx_slot_a"]),
      isCurrentRangeValid: false,
      acquireLock: () => {
        if (lockHeld) return false;
        lockHeld = true;
        return true;
      },
      releaseLock: () => {
        lockHeld = false;
        trace.push("releaseLock");
      },
      setClearing: (v) => trace.push(`setClearing:${v}`),
      clearError: () => trace.push("clearError"),
      clearTelemetry: async () => {
        trace.push("clearTelemetry");
      },
      applyPostClearReset: (reset) => {
        trace.push(`reset:${reset.accountFilter}:${reset.modelFilter}:${reset.resetRangeToToday}`);
      },
      reloadUsage: async (opts) => {
        trace.push(`reloadStart:${opts.accountId}:${opts.resetRangeToToday}`);
        await reloadGate;
        trace.push("reloadDone");
      },
      finishAndClose: () => {
        trace.push("finishAndClose");
      },
      onUnauthorized: () => trace.push("unauthorized"),
      onError: (msg) => trace.push(`error:${msg}`),
    });

    // Duplicate click while reload is still in-flight is rejected because clearing lock stays held
    await new Promise((r) => setTimeout(r, 0));
    expect(lockHeld).toBe(true);
    expect(trace).not.toContain("finishAndClose");

    const concurrent = await executeClearTelemetryFlow({
      currentAccountFilter: "",
      validAccountIds: new Set(),
      isCurrentRangeValid: true,
      acquireLock: () => !lockHeld,
      releaseLock: vi.fn(),
      setClearing: vi.fn(),
      clearError: vi.fn(),
      clearTelemetry: vi.fn(),
      applyPostClearReset: vi.fn(),
      reloadUsage: vi.fn(),
      finishAndClose: vi.fn(),
      onUnauthorized: vi.fn(),
      onError: vi.fn(),
    });
    expect(concurrent.status).toBe("locked");

    resolveReload();
    const res = await pending;
    expect(res.status).toBe("ok");
    expect(lockHeld).toBe(false);
    expect(trace).toEqual([
      "setClearing:true",
      "clearError",
      "clearTelemetry",
      "reset:cdx_slot_a::true",
      "reloadStart:cdx_slot_a:true",
      "reloadDone",
      "releaseLock",
      "finishAndClose",
    ]);

    const unauthTrace: string[] = [];
    const unauthRes = await executeClearTelemetryFlow({
      currentAccountFilter: "",
      validAccountIds: new Set(),
      isCurrentRangeValid: true,
      acquireLock: () => true,
      releaseLock: () => unauthTrace.push("releaseLock"),
      setClearing: (v) => unauthTrace.push(`setClearing:${v}`),
      clearError: () => undefined,
      clearTelemetry: async () => {
        throw { code: "ERR_UNAUTHORIZED", message: "Forbidden" };
      },
      applyPostClearReset: vi.fn(),
      reloadUsage: vi.fn(),
      finishAndClose: vi.fn(),
      onUnauthorized: () => unauthTrace.push("unauthorized"),
      onError: vi.fn(),
    });
    expect(unauthRes.status).toBe("unauthorized");
    expect(unauthTrace).toEqual([
      "setClearing:true",
      "unauthorized",
      "releaseLock",
      "setClearing:false",
    ]);
  });

  it("uses uniform dd/MM UTC axis labels across clipped multi-day edges instead of mixing HH:mm and dd/MM", () => {
    const base = makePlanSampleUsageView();
    const clipped7dView: UsageView = {
      ...base,
      buckets: [
        // UTC+7 midnight start produces a partial 17h UTC bucket on edge, 24h middle, 7h end
        {
          start: "2026-12-10T17:00:00Z",
          end: "2026-12-11T00:00:00Z",
          stats: base.summary,
        },
        {
          start: "2026-12-11T00:00:00Z",
          end: "2026-12-12T00:00:00Z",
          stats: base.summary,
        },
        {
          start: "2026-12-12T00:00:00Z",
          end: "2026-12-12T17:00:00Z",
          stats: base.summary,
        },
      ],
    };
    const html = renderToStaticMarkup(
      <UsageScreen snapshot={makeSnapshot()} initialUsageView={clipped7dView} />,
    );
    expect(html).toContain(">10/12</text>");
    expect(html).toContain(">11/12</text>");
    expect(html).toContain(">12/12</text>");
    expect(html).not.toContain(">17:00</text>");
    expect(html).not.toContain(">00:00</text>");

    // 25h span across two clipped buckets (<20h each) also selects dd/MM uniformly
    const twoClippedBuckets = [
      { start: "2026-12-10T17:00:00Z", end: "2026-12-11T00:00:00Z" },
      { start: "2026-12-11T00:00:00Z", end: "2026-12-11T18:00:00Z" },
    ];
    expect(isDailyUtcBucketSeries(twoClippedBuckets)).toBe(true);
    expect(formatUtcBucketAxisLabel(twoClippedBuckets[0]!.start, true)).toBe("10/12");

    // 24h hourly buckets use HH:mm uniformly
    const hourlyBuckets = [
      { start: "2026-12-17T08:00:00Z", end: "2026-12-17T09:00:00Z" },
      { start: "2026-12-17T09:00:00Z", end: "2026-12-17T10:00:00Z" },
    ];
    expect(isDailyUtcBucketSeries(hourlyBuckets, 24 * 3600_000)).toBe(false);
    expect(formatUtcBucketAxisLabel(hourlyBuckets[0]!.start, false)).toBe("08:00");
  });

  it("handles Usage auto-fetch decisions across clearing, reloading, deferred refresh, and fast mock completion", () => {
    expect(
      decideUsageAutoFetch({
        clearingPhase: "clearing",
        filterKey: "today||",
        skipEffectFilterKey: null,
        refreshTick: 2,
        lastHandledRefreshTick: 1,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "ignore_clearing" });

    // Filter reset commits while post-clear reload is in-flight -> skip duplicate fetch and clear skip key
    expect(
      decideUsageAutoFetch({
        clearingPhase: "reloading",
        filterKey: "today||",
        skipEffectFilterKey: "today||",
        refreshTick: 2,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "skip_post_clear_filter", clearSkipKey: true });

    // New ops-changed or focus arrives while reloading -> defer trailing refresh instead of dropping tick
    expect(
      decideUsageAutoFetch({
        clearingPhase: "reloading",
        filterKey: "today||",
        skipEffectFilterKey: "today||",
        refreshTick: 3,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "defer_refresh_after_clear", clearSkipKey: true });

    // Fast synchronous mock finishes reload before React commits idle state -> still skips duplicate filter refetch
    expect(
      decideUsageAutoFetch({
        clearingPhase: "idle",
        filterKey: "today||",
        skipEffectFilterKey: "today||",
        refreshTick: 2,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "skip_post_clear_filter", clearSkipKey: true });

    // Subsequent user filter or refreshTick change in idle triggers normal fetch
    expect(
      decideUsageAutoFetch({
        clearingPhase: "idle",
        filterKey: "7d||",
        skipEffectFilterKey: "today||",
        refreshTick: 2,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "fetch", clearSkipKey: true });
    expect(
      decideUsageAutoFetch({
        clearingPhase: "idle",
        filterKey: "today||",
        skipEffectFilterKey: "today||",
        refreshTick: 3,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: true,
      }),
    ).toEqual({ action: "fetch", clearSkipKey: true });

    // clearSkipKey stays false when another filter rendered during reloading tick
    expect(
      decideUsageAutoFetch({
        clearingPhase: "reloading",
        filterKey: "7d||",
        skipEffectFilterKey: "today||",
        refreshTick: 3,
        lastHandledRefreshTick: 2,
        initialUsageViewPresent: false,
      }),
    ).toEqual({ action: "defer_refresh_after_clear", clearSkipKey: false });

    // skip_initial when preloaded view exists at tick 0
    expect(
      decideUsageAutoFetch({
        clearingPhase: "idle",
        filterKey: "today||",
        skipEffectFilterKey: null,
        refreshTick: 0,
        lastHandledRefreshTick: 0,
        initialUsageViewPresent: true,
      }),
    ).toEqual({ action: "skip_initial" });
  });

  it("enforces fail-closed window role selection and catches malformed CSS selectors safely", () => {
    expect(resolveWindowRole(true, "", "main")).toBe("main");
    expect(resolveWindowRole(true, "", "tray")).toBe("tray");
    expect(resolveWindowRole(true, "", "overlay")).toBe("unauthorized");
    expect(resolveWindowRole(true, "", undefined)).toBe("unauthorized");
    expect(resolveWindowRole(false, "#tray", null)).toBe("tray");
    expect(resolveWindowRole(false, "", null)).toBe("main");

    const throwingContainer = {
      querySelector: () => {
        throw new DOMException("Invalid selector", "SyntaxError");
      },
    } as unknown as ParentNode;
    expect(() =>
      querySelectorSafe(throwingContainer, '[data-testid="schedule-time-bad"]"'),
    ).not.toThrow();
    expect(
      querySelectorSafe(throwingContainer, '[data-testid="schedule-time-bad"]"'),
    ).toBeNull();
  });

  it("renders fail-closed unauthorized banner without loading spinner when opsUnauthorized is true", () => {
    const html = renderToStaticMarkup(
      <UsageScreen snapshot={makeSnapshot()} opsUnauthorized={true} />,
    );
    expect(html).toContain('data-testid="usage-error-banner"');
    expect(html).toContain("Cửa sổ này không được phép.");
    expect(html).not.toContain('aria-busy="true"');
    expect(html).toContain('data-testid="usage-refresh" disabled=""');
  });
});
