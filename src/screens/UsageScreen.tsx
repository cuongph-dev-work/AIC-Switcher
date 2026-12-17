import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { Modal } from "../components/Modal";
import { SwitchDetailModal } from "../components/SwitchDetailModal";
import { api, extractErrorPayload } from "../tauri";
import type {
  AppSnapshot,
  ExportView,
  SwitchEvent,
  UsageBucket,
  UsageGroup,
  UsageQuery,
  UsageView,
} from "../types";
import { copyPreviewWithFallback } from "../utils/mainWindowPlugins";
import {
  decideUsageAutoFetch,
  executeClearTelemetryFlow,
  mergeObservedModels,
  mergePaginatedSwitches,
  type UsageClearPhase,
} from "../utils/opsControllers";
import {
  buildUsageRange,
  createStaleRequestGuard,
  formatDurationMs,
  formatLocalDateTime,
  formatOpsCounter,
  formatOpsPercent,
  formatSlotLabel,
  formatStorageLabel,
  formatSwitchKindLabel,
  formatSwitchReasonLabel,
  formatUtcBucketAxisLabel,
  getMachineLocalDateString,
  isDailyUtcBucketSeries,
  mapOpsErrorToMessage,
  toBigIntOrNull,
  type UsageRangePreset,
} from "../utils/opsFormat";
import { validateUsageModel, validateUsageRange } from "../utils/opsValidation";

interface UsageScreenProps {
  snapshot: AppSnapshot;
  refreshTick?: number;
  initialUsageView?: UsageView | null;
  initialExportView?: ExportView | null;
  opsUnauthorized?: boolean;
  onOpenSwitchDetail?: (switchId: string, triggerEl?: HTMLElement | null) => void;
  onUnauthorized?: () => void;
}

function getBucketNumber(val: number | string | null | undefined): number {
  const parsed = toBigIntOrNull(val);
  if (parsed === null || parsed <= 0n) return 0;
  const asNum = Number(parsed);
  return Number.isFinite(asNum) ? asNum : 0;
}

function BucketUsageChart({
  buckets,
  switches,
  rangeSpanMs,
}: {
  buckets: readonly UsageBucket[];
  switches: readonly SwitchEvent[];
  rangeSpanMs?: number;
}) {
  if (buckets.length === 0) {
    return (
      <div className="ops-empty-card" data-testid="usage-chart-empty">
        Chưa có dữ liệu biểu đồ trong khoảng thời gian đã chọn.
      </div>
    );
  }

  const useDailyFormat = isDailyUtcBucketSeries(buckets, rangeSpanMs);

  const maxTokenTotal = Math.max(
    1,
    ...buckets.map((b) => {
      const cached = getBucketNumber(b.stats.cached);
      const uncached = getBucketNumber(b.stats.uncached);
      const input = getBucketNumber(b.stats.input);
      const output = getBucketNumber(b.stats.output);
      return Math.max(input, cached + uncached) + output;
    }),
  );

  const chartHeight = 140;
  const totalHeight = chartHeight + 28;
  const chartWidth = Math.max(320, buckets.length * 42 + 24);
  const barWidth = 22;

  return (
    <div className="usage-chart-container">
      <div className="usage-chart-wrap">
        <svg
          className="usage-svg-chart"
          width={chartWidth}
          height={totalHeight}
          viewBox={`0 0 ${chartWidth} ${totalHeight}`}
          role="img"
          aria-label="Biểu đồ token cached, uncached, output và mốc chuyển slot theo khung giờ UTC"
        >
          <line
            x1="8"
            y1={chartHeight}
            x2={chartWidth - 8}
            y2={chartHeight}
            stroke="var(--border-subtle)"
            strokeWidth="1"
          />
          {buckets.map((bucket, idx) => {
            const x = 16 + idx * 42;
            const cached = getBucketNumber(bucket.stats.cached);
            const uncached = getBucketNumber(bucket.stats.uncached);
            const output = getBucketNumber(bucket.stats.output);

            const cachedH = Math.round((cached / maxTokenTotal) * (chartHeight - 24));
            const uncachedH = Math.round((uncached / maxTokenTotal) * (chartHeight - 24));
            const outputH = Math.round((output / maxTokenTotal) * (chartHeight - 24));

            const yOutput = chartHeight - outputH;
            const yUncached = yOutput - uncachedH;
            const yCached = yUncached - cachedH;

            const startMs = Date.parse(bucket.start);
            const endMs = Date.parse(bucket.end);
            const hasSwitch = switches.some((sw) => {
              const atMs = Date.parse(sw.at);
              return atMs >= startMs && atMs < endMs;
            });

            return (
              <g key={bucket.start}>
                {cachedH > 0 ? (
                  <rect
                    x={x}
                    y={yCached}
                    width={barWidth}
                    height={cachedH}
                    rx="2"
                    fill="var(--accent-pine)"
                  />
                ) : null}
                {uncachedH > 0 ? (
                  <rect
                    x={x}
                    y={yUncached}
                    width={barWidth}
                    height={uncachedH}
                    rx="2"
                    fill="var(--semantic-amber-fill)"
                  />
                ) : null}
                {outputH > 0 ? (
                  <rect
                    x={x}
                    y={yOutput}
                    width={barWidth}
                    height={outputH}
                    rx="2"
                    fill="var(--semantic-slate-fill)"
                  />
                ) : null}
                {hasSwitch ? (
                  <circle
                    cx={x + barWidth / 2}
                    cy="10"
                    r="4"
                    fill="var(--semantic-critical-fill)"
                  />
                ) : null}
                <text
                  x={x + barWidth / 2}
                  y={chartHeight + 16}
                  textAnchor="middle"
                  fontSize="10"
                  fill="var(--ink-muted)"
                >
                  {formatUtcBucketAxisLabel(bucket.start, useDailyFormat)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="usage-chart-legend muted-text">
        <span className="legend-item">
          <span className="legend-swatch legend-swatch--cached" />
          <span>Cached input</span>
        </span>
        <span className="legend-item">
          <span className="legend-swatch legend-swatch--uncached" />
          <span>Uncached input</span>
        </span>
        <span className="legend-item">
          <span className="legend-swatch legend-swatch--output" />
          <span>Output</span>
        </span>
        <span className="legend-item">
          <span className="legend-swatch legend-swatch--switch" />
          <span>Mốc chuyển slot</span>
        </span>
      </div>
    </div>
  );
}

function GroupBreakdownTable({
  title,
  testId,
  rows,
  formatKey,
  formatSubkey,
}: {
  title: string;
  testId: string;
  rows: readonly UsageGroup[];
  formatKey: (key: string) => string;
  formatSubkey?: (key: string) => string | null;
}) {
  return (
    <section className="card ops-section" aria-label={title} data-testid={testId}>
      <div className="ops-section-header">
        <h2 className="ops-section-title">{title}</h2>
      </div>
      {rows.length === 0 ? (
        <div className="ops-empty-card">Chưa có dữ liệu.</div>
      ) : (
        <div className="usage-table-wrap">
          <table className="usage-table tabular">
            <thead>
              <tr>
                <th scope="col">Nhóm</th>
                <th scope="col">Requests</th>
                <th scope="col">Attempts (Retry / Failover)</th>
                <th scope="col">Input</th>
                <th scope="col">Cached</th>
                <th scope="col">Uncached</th>
                <th scope="col">Output</th>
                <th scope="col">Hit / Miss</th>
                <th scope="col">P50 TTFT / P95 Dur</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const subkey = formatSubkey ? formatSubkey(row.key) : null;
                return (
                <tr key={row.key}>
                  <td>
                    <div>{formatKey(row.key)}</div>
                    {subkey ? (
                      <div className="usage-slot-email mono" title={subkey}>
                        {subkey}
                      </div>
                    ) : null}
                  </td>
                  <td className="mono">{formatOpsCounter(row.stats.requests)}</td>
                  <td className="mono">
                    {formatOpsCounter(row.stats.attempts)} ({formatOpsCounter(row.stats.retries)}/
                    {formatOpsCounter(row.stats.failovers)})
                  </td>
                  <td className="mono">{formatOpsCounter(row.stats.input)}</td>
                  <td className="mono">{formatOpsCounter(row.stats.cached)}</td>
                  <td className="mono">{formatOpsCounter(row.stats.uncached)}</td>
                  <td className="mono">{formatOpsCounter(row.stats.output)}</td>
                  <td className="mono">
                    {formatOpsPercent(row.stats.hitPct)} / {formatOpsPercent(row.stats.missPct)}
                  </td>
                  <td className="mono">
                    {formatDurationMs(row.stats.p50TtftMs)} /{" "}
                    {formatDurationMs(row.stats.p95DurationMs)}
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function UsageScreen({
  snapshot,
  refreshTick = 0,
  initialUsageView = null,
  initialExportView = null,
  opsUnauthorized = false,
  onOpenSwitchDetail,
  onUnauthorized,
}: UsageScreenProps) {
  const defaultLocalDate = getMachineLocalDateString();
  const [rangePreset, setRangePreset] = useState<UsageRangePreset>("today");
  const [customStartDate, setCustomStartDate] = useState(defaultLocalDate);
  const [customEndDate, setCustomEndDate] = useState(defaultLocalDate);
  const [accountFilter, setAccountFilter] = useState<string>("");
  const [modelFilter, setModelFilter] = useState<string>("");

  const [usageView, setUsageView] = useState<UsageView | null>(() =>
    opsUnauthorized ? null : initialUsageView,
  );
  const [querySpanMs, setQuerySpanMs] = useState<number | undefined>(undefined);
  const [observedModels, setObservedModels] = useState<readonly string[]>(() =>
    !opsUnauthorized && initialUsageView
      ? mergeObservedModels([], initialUsageView.byModel)
      : [],
  );
  const observedModelsRef = useRef<readonly string[]>(observedModels);
  observedModelsRef.current = observedModels;

  const [localUnauthorized, setLocalUnauthorized] = useState(opsUnauthorized);
  const [loading, setLoading] = useState(
    () => initialUsageView === null && !opsUnauthorized,
  );
  const [refreshing, setRefreshing] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [filterError, setFilterError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(() =>
    opsUnauthorized
      ? mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        })
      : null,
  );

  const [exportView, setExportView] = useState<ExportView | null>(() =>
    opsUnauthorized ? null : initialExportView,
  );
  const [exportModalOpen, setExportModalOpen] = useState(
    () => !opsUnauthorized && initialExportView !== null,
  );
  const [exporting, setExporting] = useState(false);
  const [exportCopyState, setExportCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportTriggerEl, setExportTriggerEl] = useState<HTMLElement | null>(null);

  const [clearConfirmOpen, setClearConfirmOpen] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [clearError, setClearError] = useState<string | null>(null);
  const [clearTriggerEl, setClearTriggerEl] = useState<HTMLElement | null>(null);

  const [internalSwitchId, setInternalSwitchId] = useState<string | null>(null);
  const [internalSwitchTrigger, setInternalSwitchTrigger] = useState<HTMLElement | null>(null);

  const rootRef = useRef<HTMLDivElement>(null);
  const refreshBtnRef = useRef<HTMLButtonElement>(null);
  const exportTextareaRef = useRef<HTMLTextAreaElement>(null);
  const mountedRef = useRef(true);
  const staleGuardRef = useRef(createStaleRequestGuard());
  const activeQueryRef = useRef<Pick<UsageQuery, "from" | "to" | "accountId" | "model"> | null>(
    null,
  );
  const clearingPhaseRef = useRef<UsageClearPhase>("idle");
  const pendingRefreshAfterClearRef = useRef(false);
  const exportingRef = useRef(false);
  const refreshTickRef = useRef(refreshTick);
  refreshTickRef.current = refreshTick;
  const lastHandledRefreshTickRef = useRef(refreshTick);
  const skipEffectFilterKeyRef = useRef<string | null>(null);
  const exportSeqRef = useRef(0);
  const unauthorizedRef = useRef(opsUnauthorized);
  unauthorizedRef.current = opsUnauthorized || localUnauthorized;

  useEffect(() => {
    mountedRef.current = true;
    const guard = staleGuardRef.current;
    return () => {
      mountedRef.current = false;
      guard.invalidate();
    };
  }, []);

  const handleLocalUnauthorized = useCallback((message?: string) => {
    unauthorizedRef.current = true;
    setLocalUnauthorized(true);
    staleGuardRef.current.invalidate();
    exportSeqRef.current += 1;
    pendingRefreshAfterClearRef.current = false;
    skipEffectFilterKeyRef.current = null;
    activeQueryRef.current = null;
    observedModelsRef.current = [];
    setUsageView(null);
    setQuerySpanMs(undefined);
    setObservedModels([]);
    setExportView(null);
    setExportError(null);
    setExportModalOpen(false);
    setClearError(null);
    setClearConfirmOpen(false);
    setInternalSwitchId(null);
    setLoading(false);
    setRefreshing(false);
    setLoadingMore(false);
    setLoadError(
      message ??
        mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        }),
    );
  }, []);

  useEffect(() => {
    if (opsUnauthorized) {
      handleLocalUnauthorized();
    }
  }, [handleLocalUnauthorized, opsUnauthorized]);

  const validAccountIds = useMemo(
    () => new Set(snapshot.codexAccounts.map((a) => a.id)),
    [snapshot.codexAccounts],
  );

  const slotNamesById = useMemo(
    () => new Map(snapshot.codexAccounts.map((a) => [a.id, a.name])),
    [snapshot.codexAccounts],
  );

  const slotEmailsById = useMemo(
    () => new Map(snapshot.codexAccounts.map((a) => [a.id, a.email])),
    [snapshot.codexAccounts],
  );

  const slotOptions = useMemo(() => {
    const seen = new Set<string>();
    const options: { id: string; label: string }[] = [];
    for (const acc of snapshot.codexAccounts) {
      seen.add(acc.id);
      options.push({ id: acc.id, label: acc.name });
    }
    for (const grp of usageView?.bySlot ?? []) {
      if (!seen.has(grp.key)) {
        seen.add(grp.key);
        options.push({ id: grp.key, label: formatSlotLabel(grp.key, slotNamesById) });
      }
    }
    if (accountFilter && !seen.has(accountFilter)) {
      options.push({
        id: accountFilter,
        label: formatSlotLabel(accountFilter, slotNamesById),
      });
    }
    return options;
  }, [accountFilter, slotNamesById, snapshot.codexAccounts, usageView?.bySlot]);

  const resolveValidatedQuery = useCallback(
    (overrides?: {
      accountId?: string | null;
      model?: string | null;
      rangePreset?: UsageRangePreset;
    }): {
      from: string;
      to: string;
      accountId: string | null;
      model: string | null;
    } | null => {
      const effectivePreset = overrides?.rangePreset ?? rangePreset;
      const range = buildUsageRange(effectivePreset, customStartDate, customEndDate);
      const rangeCheck = validateUsageRange(range.from, range.to);
      if (!rangeCheck.ok) {
        setFilterError(rangeCheck.message);
        const target = rootRef.current?.querySelector<HTMLElement>(
          rangeCheck.fieldSelector,
        );
        target?.focus();
        return null;
      }

      const rawModel =
        overrides !== undefined && overrides.model !== undefined
          ? overrides.model
          : modelFilter;
      const modelCheck = validateUsageModel(rawModel, observedModelsRef.current);
      if (!modelCheck.ok) {
        setFilterError(modelCheck.message);
        const target = rootRef.current?.querySelector<HTMLElement>(
          modelCheck.fieldSelector,
        );
        target?.focus();
        return null;
      }

      setFilterError(null);
      return {
        from: range.from,
        to: range.to,
        accountId:
          overrides !== undefined && overrides.accountId !== undefined
            ? overrides.accountId
            : accountFilter || null,
        model: modelCheck.value,
      };
    },
    [accountFilter, customEndDate, customStartDate, modelFilter, rangePreset],
  );

  const fetchUsage = useCallback(
    async (
      offset: number | null = null,
      append = false,
      overrides?: {
        accountId?: string | null;
        model?: string | null;
        rangePreset?: UsageRangePreset;
      },
    ) => {
      if (unauthorizedRef.current || opsUnauthorized) {
        return;
      }
      const queryBase =
        append && activeQueryRef.current
          ? activeQueryRef.current
          : resolveValidatedQuery(overrides);
      if (!queryBase) {
        staleGuardRef.current.invalidate();
        setRefreshing(false);
        setLoadingMore(false);
        return;
      }
      if (!append) {
        activeQueryRef.current = queryBase;
      }

      const seq = staleGuardRef.current.next();
      if (append) {
        setLoadingMore(true);
      } else {
        setRefreshing(true);
      }

      try {
        const res = await api.getUsage({
          from: queryBase.from,
          to: queryBase.to,
          accountId: queryBase.accountId,
          model: queryBase.model,
          offset,
        });
        if (
          !mountedRef.current ||
          !staleGuardRef.current.isCurrent(seq) ||
          unauthorizedRef.current
        ) {
          return;
        }
        const spanMs = Date.parse(queryBase.to) - Date.parse(queryBase.from);
        setQuerySpanMs(Number.isFinite(spanMs) ? spanMs : undefined);
        setUsageView((prev) =>
          append && prev
            ? {
                ...res,
                switches: mergePaginatedSwitches(prev.switches, res.switches),
              }
            : res,
        );
        setObservedModels((prev) => mergeObservedModels(prev, res.byModel));
        setLoadError(null);
        setLoading(false);
      } catch (err: unknown) {
        if (!mountedRef.current || !staleGuardRef.current.isCurrent(seq)) {
          return;
        }
        const payload = extractErrorPayload(err);
        if (payload.code === "ERR_UNAUTHORIZED") {
          handleLocalUnauthorized(mapOpsErrorToMessage(payload));
          onUnauthorized?.();
          return;
        }
        if (unauthorizedRef.current) {
          return;
        }
        setLoading(false);
        setLoadError(mapOpsErrorToMessage(payload));
      } finally {
        if (mountedRef.current && staleGuardRef.current.isCurrent(seq)) {
          setRefreshing(false);
          setLoadingMore(false);
        }
      }
    },
    [handleLocalUnauthorized, onUnauthorized, opsUnauthorized, resolveValidatedQuery],
  );

  const filterKey = `${rangePreset}|${customStartDate}|${customEndDate}|${accountFilter}|${modelFilter}`;

  useEffect(() => {
    if (unauthorizedRef.current || opsUnauthorized) {
      return;
    }
    const decision = decideUsageAutoFetch({
      clearingPhase: clearingPhaseRef.current,
      filterKey,
      skipEffectFilterKey: skipEffectFilterKeyRef.current,
      refreshTick,
      lastHandledRefreshTick: lastHandledRefreshTickRef.current,
      initialUsageViewPresent: initialUsageView !== null,
    });
    switch (decision.action) {
      case "ignore_clearing":
        lastHandledRefreshTickRef.current = refreshTick;
        return;
      case "skip_post_clear_filter":
        skipEffectFilterKeyRef.current = null;
        return;
      case "defer_refresh_after_clear":
        if (decision.clearSkipKey) {
          skipEffectFilterKeyRef.current = null;
        }
        lastHandledRefreshTickRef.current = refreshTick;
        pendingRefreshAfterClearRef.current = true;
        return;
      case "skip_initial":
        skipEffectFilterKeyRef.current = null;
        lastHandledRefreshTickRef.current = refreshTick;
        return;
      case "fetch":
        skipEffectFilterKeyRef.current = null;
        lastHandledRefreshTickRef.current = refreshTick;
        void fetchUsage(null, false);
        return;
    }
  }, [fetchUsage, filterKey, initialUsageView, opsUnauthorized, refreshTick]);

  useEffect(() => {
    if (unauthorizedRef.current || opsUnauthorized) {
      pendingRefreshAfterClearRef.current = false;
      return;
    }
    if (!clearing && pendingRefreshAfterClearRef.current) {
      pendingRefreshAfterClearRef.current = false;
      skipEffectFilterKeyRef.current = null;
      void fetchUsage(null, false);
    }
  }, [clearing, fetchUsage, opsUnauthorized]);

  const handleOpenExport = async (triggerEl: HTMLElement | null) => {
    if (
      exportingRef.current ||
      clearingPhaseRef.current !== "idle" ||
      unauthorizedRef.current ||
      opsUnauthorized
    ) {
      return;
    }
    const validated = resolveValidatedQuery();
    if (!validated) return;

    const exportSeq = ++exportSeqRef.current;
    exportingRef.current = true;
    setExportTriggerEl(triggerEl);
    setExportModalOpen(true);
    setExporting(true);
    setExportCopyState("idle");
    setExportError(null);
    setExportView(null);

    try {
      const view = await api.exportUsage({
        from: validated.from,
        to: validated.to,
        accountId: validated.accountId,
        model: validated.model,
      });
      if (
        !mountedRef.current ||
        unauthorizedRef.current ||
        exportSeqRef.current !== exportSeq
      ) {
        return;
      }
      setExportView(view);
    } catch (err: unknown) {
      if (!mountedRef.current || exportSeqRef.current !== exportSeq) return;
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        handleLocalUnauthorized(mapOpsErrorToMessage(payload));
        onUnauthorized?.();
        return;
      }
      if (unauthorizedRef.current) return;
      setExportError(mapOpsErrorToMessage(payload));
    } finally {
      exportingRef.current = false;
      if (mountedRef.current && exportSeqRef.current === exportSeq) {
        setExporting(false);
      }
    }
  };

  const handleCopyExport = async () => {
    if (!exportView) return;
    setExportError(null);
    const jsonText = JSON.stringify(exportView, null, 2);
    const res = await copyPreviewWithFallback(jsonText);
    if (!mountedRef.current) return;
    if (res.copied) {
      setExportCopyState("copied");
      return;
    }
    setExportCopyState("failed");
    setExportError(res.errorMessage);
    exportTextareaRef.current?.focus();
    exportTextareaRef.current?.select();
  };

  const handleClearConfirm = async () => {
    if (unauthorizedRef.current || opsUnauthorized) return;
    const currentRange = buildUsageRange(rangePreset, customStartDate, customEndDate);
    const isCurrentRangeValid = validateUsageRange(
      currentRange.from,
      currentRange.to,
    ).ok;

    await executeClearTelemetryFlow({
      currentAccountFilter: accountFilter,
      validAccountIds,
      isCurrentRangeValid,
      acquireLock: () => {
        if (clearingPhaseRef.current !== "idle") return false;
        clearingPhaseRef.current = "clearing";
        pendingRefreshAfterClearRef.current = false;
        return true;
      },
      releaseLock: () => {
        clearingPhaseRef.current = "idle";
      },
      setClearing: (value) => {
        if (mountedRef.current) {
          setClearing(value);
        }
      },
      clearError: () => {
        if (mountedRef.current) {
          setClearError(null);
        }
      },
      clearTelemetry: () => api.clearTelemetry({ confirm: true }),
      applyPostClearReset: ({
        modelFilter: nextModelFilter,
        accountFilter: nextAccountFilter,
        resetRangeToToday,
      }) => {
        if (!mountedRef.current) return;
        clearingPhaseRef.current = "reloading";
        const nextPreset: UsageRangePreset = resetRangeToToday ? "today" : rangePreset;
        const nextKey = `${nextPreset}|${customStartDate}|${customEndDate}|${nextAccountFilter}|${nextModelFilter}`;
        skipEffectFilterKeyRef.current = nextKey !== filterKey ? nextKey : null;
        lastHandledRefreshTickRef.current = refreshTickRef.current;

        staleGuardRef.current.invalidate();
        activeQueryRef.current = null;
        observedModelsRef.current = [];

        setRefreshing(false);
        setLoadingMore(false);
        setUsageView(null);
        setQuerySpanMs(undefined);
        setObservedModels([]);
        setFilterError(null);
        if (resetRangeToToday) {
          setRangePreset("today");
        }
        setModelFilter(nextModelFilter);
        setAccountFilter(nextAccountFilter);
        setExportModalOpen(false);
        setExportView(null);
        setExportError(null);
        setInternalSwitchId(null);
      },
      reloadUsage: async ({ accountId, resetRangeToToday }) => {
        if (!mountedRef.current) return;
        await fetchUsage(null, false, {
          accountId,
          model: null,
          rangePreset: resetRangeToToday ? "today" : undefined,
        });
      },
      finishAndClose: () => {
        if (!mountedRef.current) return;
        setClearing(false);
        setClearConfirmOpen(false);
      },
      onUnauthorized: (payload) => {
        if (!mountedRef.current) return;
        handleLocalUnauthorized(mapOpsErrorToMessage(payload));
        onUnauthorized?.();
      },
      onError: (message) => {
        if (!mountedRef.current) return;
        setClearError(message);
      },
    });
  };

  const isUnauthorized = opsUnauthorized || localUnauthorized;
  const storageUnavailable = usageView?.storage === "unavailable";
  const storagePartial = usageView?.storage === "partial";
  const isEmpty =
    usageView !== null &&
    toBigIntOrNull(usageView.summary.requests) === 0n &&
    usageView.switches.length === 0;

  if (loading && !usageView && !isUnauthorized) {
    return (
      <div ref={rootRef} tabIndex={-1} className="screen-root ops-page" data-testid="usage-page">
        <div className="page-header">
          <div>
            <h1 className="page-title">Usage &amp; Telemetry</h1>
            <p className="page-subtitle">Đang tải dữ liệu telemetry...</p>
          </div>
        </div>
        <div className="ops-skeleton-grid" aria-busy="true">
          <div className="card skeleton-row" />
          <div className="card skeleton-row" />
        </div>
      </div>
    );
  }

  return (
    <div ref={rootRef} tabIndex={-1} className="screen-root ops-page" data-testid="usage-page">
      <div className="page-header">
        <div>
          <h1 className="page-title">Usage &amp; Telemetry</h1>
          <p className="page-subtitle">
            {usageView
              ? `Lưu trữ: ${formatStorageLabel(usageView.storage)} · Request sinh nội dung qua Local Proxy`
              : "Thống kê sử dụng Codex Local Proxy"}
          </p>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            data-testid="usage-export"
            disabled={isUnauthorized || !usageView || storageUnavailable || exporting || clearing}
            onClick={(e) => void handleOpenExport(e.currentTarget)}
          >
            <Download size={13} />
            <span>Xuất JSON</span>
          </button>

          <button
            type="button"
            className="btn btn--danger"
            data-testid="usage-clear"
            disabled={isUnauthorized || !usageView || storageUnavailable || clearing}
            onClick={(e) => {
              setClearError(null);
              setClearTriggerEl(e.currentTarget);
              setClearConfirmOpen(true);
            }}
          >
            <Trash2 size={13} />
            <span>Xóa telemetry</span>
          </button>

          <button
            ref={refreshBtnRef}
            type="button"
            className="btn btn--primary"
            data-testid="usage-refresh"
            disabled={isUnauthorized || refreshing || clearing}
            onClick={() => void fetchUsage(null, false)}
          >
            <RefreshCw size={13} className={refreshing ? "spin" : undefined} />
            <span>Tải lại</span>
          </button>
        </div>
      </div>

      {/* Scope disclaimer — no fabricated start date */}
      <div className="ops-note-box" data-testid="usage-scope-note">
        <strong>Phạm vi số liệu:</strong> Chỉ ghi nhận các request sinh nội dung Codex đi qua Local
        Codex Proxy (không bao gồm lượt đánh thức, Prime thủ công, `/health`, đọc quota hay tệp
        <span className="mono"> api_usage.json</span> cũ). Trường <span className="mono">input</span>{" "}
        đã bao gồm <span className="mono">cached</span>; không cộng <span className="mono">cached</span>{" "}
        vào <span className="mono">input</span> lần nữa.
      </div>

      {/* Filters */}
      <section className="card usage-filter-bar" aria-label="Bộ lọc thống kê Usage">
        <label className="schedule-field">
          <span className="field-label">Khoảng thời gian</span>
          <select
            className="select-input"
            data-testid="usage-range"
            value={rangePreset}
            disabled={isUnauthorized}
            onChange={(e) => setRangePreset(e.target.value as UsageRangePreset)}
          >
            <option value="today">Hôm nay đến hiện tại</option>
            <option value="24h">24 giờ qua</option>
            <option value="7d">7 ngày qua</option>
            <option value="custom">Tùy chọn (tối đa 31 ngày)</option>
          </select>
        </label>

        {rangePreset === "custom" ? (
          <>
            <label className="schedule-field">
              <span className="field-label">Từ ngày (giờ máy)</span>
              <input
                type="date"
                className="text-input"
                data-testid="usage-range-start"
                value={customStartDate}
                disabled={isUnauthorized}
                onChange={(e) => setCustomStartDate(e.target.value)}
              />
            </label>
            <label className="schedule-field">
              <span className="field-label">Đến hết ngày (giờ máy)</span>
              <input
                type="date"
                className="text-input"
                data-testid="usage-range-end"
                value={customEndDate}
                disabled={isUnauthorized}
                onChange={(e) => setCustomEndDate(e.target.value)}
              />
            </label>
          </>
        ) : null}

        <label className="schedule-field">
          <span className="field-label">Slot Codex</span>
          <select
            className="select-input"
            data-testid="usage-slot"
            value={accountFilter}
            disabled={isUnauthorized}
            onChange={(e) => setAccountFilter(e.target.value)}
          >
            <option value="">Tất cả slot</option>
            {slotOptions.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>

        <label className="schedule-field">
          <span className="field-label">Model</span>
          <select
            className="select-input"
            data-testid="usage-model"
            value={modelFilter}
            disabled={isUnauthorized}
            onChange={(e) => setModelFilter(e.target.value)}
          >
            <option value="">Tất cả model</option>
            <option value="unknown">unknown</option>
            {observedModels.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </label>
      </section>

      {filterError ? (
        <div className="inline-alert" role="alert" data-testid="usage-filter-error">
          <AlertCircle size={15} />
          <span>{filterError}</span>
        </div>
      ) : null}

      {loadError ? (
        <div className="inline-alert" role="alert" data-testid="usage-error-banner">
          <AlertCircle size={15} />
          <span>
            {usageView
              ? `${loadError} Đang giữ bản đọc cuối (dữ liệu có thể đã cũ).`
              : loadError}
          </span>
        </div>
      ) : null}

      {storagePartial ? (
        <div className="inline-alert inline-alert--warning" role="status">
          <AlertTriangle size={15} />
          <span>
            Kho telemetry đang ở trạng thái thiếu một phần mẫu (`partial`). Số liệu chỉ phản ánh các
            mẫu đã ghi hoàn chỉnh.
          </span>
        </div>
      ) : null}

      {storageUnavailable ? (
        <div
          className="inline-alert"
          role="alert"
          data-testid="usage-storage-unavailable"
        >
          <AlertCircle size={15} />
          <span>
            Kho telemetry không khả dụng (`unavailable`). Đã tắt thao tác xuất JSON và xóa dữ liệu.
          </span>
        </div>
      ) : null}

      {usageView ? (
        <>
          {isEmpty ? (
            <div className="card ops-empty-card" data-testid="usage-empty-state">
              Chưa có dữ liệu
            </div>
          ) : null}

          {/* KPI summary + coverage */}
          <section className="usage-kpi-grid" aria-label="Chỉ số tổng hợp Usage">
            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">Requests (OK / Lỗi / Hủy)</span>
              <strong className="ops-stat-value mono" data-testid="usage-kpi-requests">
                {formatOpsCounter(usageView.summary.requests)}
              </strong>
              <span className="ops-stat-sub mono">
                {formatOpsCounter(usageView.summary.successes)} /{" "}
                {formatOpsCounter(usageView.summary.errors)} /{" "}
                {formatOpsCounter(usageView.summary.cancelled)}
              </span>
            </div>

            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">Lần thử (Retry / Failover)</span>
              <strong className="ops-stat-value mono" data-testid="usage-kpi-attempts">
                {formatOpsCounter(usageView.summary.attempts)}
              </strong>
              <span className="ops-stat-sub mono">
                {formatOpsCounter(usageView.summary.retries)} retry ·{" "}
                {formatOpsCounter(usageView.summary.failovers)} failover
              </span>
            </div>

            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">Input / Cached / Uncached</span>
              <strong className="ops-stat-value mono" data-testid="usage-kpi-tokens">
                {formatOpsCounter(usageView.summary.input)} /{" "}
                {formatOpsCounter(usageView.summary.cached)} /{" "}
                {formatOpsCounter(usageView.summary.uncached)}
              </strong>
              <span className="ops-stat-sub mono">
                Output: {formatOpsCounter(usageView.summary.output)} · Mẫu input:{" "}
                {formatOpsCounter(usageView.summary.coverage.inputN)}
              </span>
            </div>

            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">Cache Hit / Miss</span>
              <strong className="ops-stat-value mono" data-testid="usage-kpi-hit">
                {formatOpsPercent(usageView.summary.hitPct)} /{" "}
                {formatOpsPercent(usageView.summary.missPct)}
              </strong>
              <span className="ops-stat-sub mono">
                Request có hit: {formatOpsPercent(usageView.summary.requestsWithHitPct)} (cặp:{" "}
                {formatOpsCounter(usageView.summary.coverage.pairedN)})
              </span>
            </div>

            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">Prompt P50 / P95</span>
              <strong className="ops-stat-value mono">
                {formatOpsCounter(usageView.summary.p50Input)} /{" "}
                {formatOpsCounter(usageView.summary.p95Input)}
              </strong>
              <span className="ops-stat-sub mono">
                Mẫu prompt: {formatOpsCounter(usageView.summary.coverage.promptN)}
              </span>
            </div>

            <div className="card ops-stat-card tabular">
              <span className="ops-stat-label">TTFT P50 / Duration P95</span>
              <strong className="ops-stat-value mono">
                {formatDurationMs(usageView.summary.p50TtftMs)} /{" "}
                {formatDurationMs(usageView.summary.p95DurationMs)}
              </strong>
              <span className="ops-stat-sub mono">
                TTFT n={formatOpsCounter(usageView.summary.coverage.ttftN)} · Dur n=
                {formatOpsCounter(usageView.summary.coverage.durationN)}
              </span>
            </div>
          </section>

          {/* Chart + companion table */}
          <section className="card ops-section usage-chart-card" aria-label="Biểu đồ theo khung thời gian">
            <div className="ops-section-header">
              <h2 className="ops-section-title">Diễn biến token, cache &amp; độ trễ (UTC)</h2>
              <span className="muted-text tabular">{usageView.buckets.length} khung</span>
            </div>

            <BucketUsageChart
              buckets={usageView.buckets}
              switches={usageView.switches}
              rangeSpanMs={querySpanMs}
            />

            {usageView.buckets.length > 0 ? (
              <div className="usage-table-wrap">
                <table className="usage-table tabular">
                  <thead>
                    <tr>
                      <th scope="col">Khung UTC</th>
                      <th scope="col">Req</th>
                      <th scope="col">Cached</th>
                      <th scope="col">Uncached</th>
                      <th scope="col">Output</th>
                      <th scope="col">Hit / Miss</th>
                      <th scope="col">P50 TTFT / P95 Dur</th>
                    </tr>
                  </thead>
                  <tbody>
                    {usageView.buckets.map((b) => (
                      <tr key={b.start}>
                        <td className="mono">{formatLocalDateTime(b.start, "UTC")}</td>
                        <td className="mono">{formatOpsCounter(b.stats.requests)}</td>
                        <td className="mono">{formatOpsCounter(b.stats.cached)}</td>
                        <td className="mono">{formatOpsCounter(b.stats.uncached)}</td>
                        <td className="mono">{formatOpsCounter(b.stats.output)}</td>
                        <td className="mono">
                          {formatOpsPercent(b.stats.hitPct)} / {formatOpsPercent(b.stats.missPct)}
                        </td>
                        <td className="mono">
                          {formatDurationMs(b.stats.p50TtftMs)} /{" "}
                          {formatDurationMs(b.stats.p95DurationMs)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </section>

          <GroupBreakdownTable
            title="Theo Slot Codex"
            testId="usage-by-slot"
            rows={usageView.bySlot}
            formatKey={(key) => formatSlotLabel(key, slotNamesById)}
            formatSubkey={(key) => slotEmailsById.get(key) ?? null}
          />

          <GroupBreakdownTable
            title="Theo Model"
            testId="usage-by-model"
            rows={usageView.byModel}
            formatKey={(key) => key}
          />

          {/* Switch timeline */}
          <section className="card ops-section" aria-label="Danh sách chuyển slot">
            <div className="ops-section-header">
              <h2 className="ops-section-title">
                Lịch sử chuyển slot ({usageView.switches.length})
              </h2>
              <span className="muted-text">
                Đổi serving không đồng nghĩa chuyển thực tế cùng phiên
              </span>
            </div>

            {usageView.switches.length === 0 ? (
              <div className="ops-empty-card">Chưa có sự kiện chuyển slot trong khoảng lọc.</div>
            ) : (
              <div className="ops-switch-list">
                {usageView.switches.map((sw) => {
                  const swTime = formatLocalDateTime(sw.at);
                  const fromLabel = formatSlotLabel(sw.fromSlot, slotNamesById);
                  const toLabel = formatSlotLabel(sw.toSlot, slotNamesById);
                  return (
                    <div key={sw.id} className="ops-switch-row">
                      <div className="ops-switch-main">
                        <span className="mono tabular">{swTime}</span>
                        <span
                          className={`status-pill ${
                            sw.kind === "session" ? "status-pill--ok" : "status-pill--info"
                          }`}
                        >
                          {formatSwitchKindLabel(sw.kind)}
                        </span>
                        <span>
                          {fromLabel} → {toLabel}
                        </span>
                        <span className="muted-text">
                          {formatSwitchReasonLabel(sw.reason)}
                          {sw.model ? ` · ${sw.model}` : ""}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn btn--sm"
                        data-testid={`usage-switch-${sw.id}`}
                        aria-label={`Xem chi tiết chuyển slot lúc ${swTime}: ${fromLabel} sang ${toLabel}`}
                        onClick={(e) => {
                          if (onOpenSwitchDetail) {
                            onOpenSwitchDetail(sw.id, e.currentTarget);
                          } else {
                            setInternalSwitchTrigger(e.currentTarget);
                            setInternalSwitchId(sw.id);
                          }
                        }}
                      >
                        <Activity size={12} />
                        <span>Chi tiết</span>
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            {usageView.nextOffset !== null ? (
              <div className="usage-more-row">
                <button
                  type="button"
                  className="btn"
                  data-testid="usage-more"
                  disabled={isUnauthorized || loadingMore || refreshing}
                  onClick={() => void fetchUsage(usageView.nextOffset, true)}
                >
                  {loadingMore ? "Đang tải thêm..." : "Xem thêm"}
                </button>
              </div>
            ) : null}
          </section>
        </>
      ) : null}

      {/* Export Modal */}
      {exportModalOpen ? (
        <Modal
          title="Xuất JSON Usage đã ẩn danh"
          subtitle="Thay mã/tên slot bằng bí danh đánh số; không chứa phiên, prompt hay khóa bí mật"
          testId="usage-export-modal"
          closeDisabled={exporting}
          returnFocusElement={exportTriggerEl}
          fallbackFocusTargets={[refreshBtnRef.current, rootRef.current]}
          onClose={() => {
            if (!exporting) {
              setExportModalOpen(false);
              setExportView(null);
              setExportError(null);
            }
          }}
          footer={
            <>
              <button
                type="button"
                className="btn"
                data-testid="usage-export-close-btn"
                disabled={exporting}
                onClick={() => {
                  setExportModalOpen(false);
                  setExportView(null);
                  setExportError(null);
                }}
              >
                Đóng
              </button>
              <button
                type="button"
                className="btn btn--primary"
                data-testid="usage-export-copy-btn"
                disabled={exporting || !exportView}
                onClick={() => void handleCopyExport()}
              >
                <Copy size={12} />
                <span>{exportCopyState === "copied" ? "Đã chép JSON" : "Sao chép JSON"}</span>
              </button>
            </>
          }
        >
          {exporting ? (
            <div className="muted-text" aria-busy="true">
              Đang tổng hợp dữ liệu ẩn danh...
            </div>
          ) : null}

          {exportView ? (
            <textarea
              ref={exportTextareaRef}
              readOnly
              className="ask-ai-textarea mono"
              data-testid="usage-export-json"
              aria-label="Nội dung JSON Usage đã ẩn danh"
              rows={12}
              value={JSON.stringify(exportView, null, 2)}
              onFocus={(e) => e.currentTarget.select()}
            />
          ) : null}

          {exportCopyState === "copied" ? (
            <div className="ops-copy-ok" role="status">
              <CheckCircle2 size={13} />
              <span>Đã sao chép JSON vào clipboard.</span>
            </div>
          ) : null}

          {exportError ? (
            <div className="inline-alert" role="alert">
              <AlertCircle size={14} />
              <span>{exportError}</span>
            </div>
          ) : null}
        </Modal>
      ) : null}

      {/* Clear Telemetry Confirm Modal */}
      {clearConfirmOpen ? (
        <Modal
          title="Xác nhận xóa lịch sử telemetry"
          subtitle="Thao tác không thể hoàn tác"
          testId="usage-clear-modal"
          closeDisabled={clearing}
          returnFocusElement={clearTriggerEl}
          fallbackFocusTargets={[refreshBtnRef.current, rootRef.current]}
          onClose={() => {
            if (!clearing) setClearConfirmOpen(false);
          }}
          footer={
            <>
              <button
                type="button"
                className="btn"
                data-testid="usage-clear-cancel-btn"
                disabled={clearing}
                onClick={() => setClearConfirmOpen(false)}
              >
                Hủy
              </button>
              <button
                type="button"
                className="btn btn--danger"
                data-testid="usage-clear-confirm-btn"
                disabled={clearing}
                onClick={() => void handleClearConfirm()}
              >
                {clearing ? "Đang xóa..." : "Xác nhận xóa"}
              </button>
            </>
          }
        >
          <p>
            Thao tác này xóa toàn bộ lịch sử telemetry mới (<span className="mono">requests</span>,{" "}
            <span className="mono">attempts</span>, <span className="mono">switches</span>,{" "}
            <span className="mono">quota_samples</span>) và hủy các bản xem trước đang mở. Hệ
            thống sẽ <strong>giữ nguyên</strong> lịch đánh thức, các lượt đánh thức đã chạy, cache
            quota vận hành và tệp <span className="mono">api_usage.json</span> cũ.
          </p>
          {clearError ? (
            <div className="inline-alert" role="alert">
              <AlertCircle size={14} />
              <span>{clearError}</span>
            </div>
          ) : null}
        </Modal>
      ) : null}

      {internalSwitchId ? (
        <SwitchDetailModal
          switchId={internalSwitchId}
          accounts={snapshot.codexAccounts}
          returnFocusElement={internalSwitchTrigger}
          onNotFound={() => {
            void fetchUsage(null, false);
          }}
          onUnauthorized={() => {
            handleLocalUnauthorized();
            onUnauthorized?.();
          }}
          onClose={() => setInternalSwitchId(null)}
        />
      ) : null}
    </div>
  );
}
