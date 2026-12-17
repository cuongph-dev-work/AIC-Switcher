import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SwitchDetailModal } from "../components/SwitchDetailModal";
import type { AppSnapshot, ExportView, SwitchDetail, UsageGroup, UsageView } from "../types";
import {
  computePostClearFilters,
  mergeObservedModels,
  mergePaginatedSwitches,
} from "../utils/opsControllers";
import { UsageScreen } from "./UsageScreen";

function makeSnapshot(): AppSnapshot {
  return {
    codexAccounts: [
      {
        id: "cdx_slot_a",
        name: "Slot Alpha",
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
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "7f3a",
    },
    proxyStatus: {
      state: "running",
      baseUrl: "http://127.0.0.1:8783/v1",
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
    expect(textareaMatch?.[1] ?? "").toContain("Slot 1");
    expect(textareaMatch?.[1] ?? "").not.toContain("Slot Alpha");
    expect(textareaMatch?.[1] ?? "").not.toContain("cdx_slot_a");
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
});
