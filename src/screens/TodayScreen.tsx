import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CalendarClock,
  RefreshCw,
  Stethoscope,
} from "lucide-react";
import { Modal } from "../components/Modal";
import { ScheduleDrawer } from "../components/ScheduleDrawer";
import { api, extractErrorPayload } from "../tauri";
import type {
  AppSnapshot,
  AppTab,
  OpsAlert,
  TodayView,
  WakeupRun,
} from "../types";
import { mapErrorToMessage } from "../utils/messages";
import {
  createStaleRequestGuard,
  formatAlertCopy,
  formatDataAge,
  formatLocalDateTime,
  formatLocalTime,
  formatOpsPercent,
  formatRecoveryLabel,
  formatRunReasonLabel,
  formatRunStatusLabel,
  formatSlotLabel,
  formatStorageLabel,
  formatSwitchKindLabel,
  formatSwitchReasonLabel,
  getMachineLocalDateString,
  mapOpsErrorToMessage,
  splitTodayRuns,
} from "../utils/opsFormat";

interface TodayScreenProps {
  snapshot: AppSnapshot;
  refreshTick?: number;
  initialTodayView?: TodayView | null;
  focusedAlertId?: string | null;
  initialScheduleAccountId?: string | null;
  onConsumeInitialScheduleAccount?: () => void;
  onOpenDiagnostics?: (accountId?: string | null, triggerEl?: HTMLElement | null) => void;
  onOpenSwitchDetail?: (switchId: string, triggerEl?: HTMLElement | null) => void;
  onTriggerCodexRelogin?: (accountId: string, triggerEl?: HTMLElement | null) => void;
  onNavigateTab?: (tab: AppTab) => void;
  onCommitSnapshot?: (next: AppSnapshot) => void;
  onAlertsCountChange?: (count: number) => void;
  onUnauthorized?: () => void;
}

const LIVE_RUN_STATUSES = new Set(["queued", "checking", "sending", "verifying"]);

export type AlertActionOutcome =
  | { type: "expired"; message: string }
  | { type: "missing_target"; message: string }
  | { type: "relogin"; accountId: string }
  | { type: "diagnose"; accountId: string | null }
  | { type: "pool" }
  | { type: "confirm_retry"; run: WakeupRun }
  | { type: "run_detail"; run: WakeupRun };

export async function executeTodayAlertAction(deps: {
  alertId: string;
  fetchLatestToday: () => Promise<TodayView | null>;
  hasCodexAccount: (accountId: string) => boolean;
}): Promise<AlertActionOutcome | null> {
  const latest = await deps.fetchLatestToday();
  if (!latest) return null;

  const currentAlert = latest.alerts.find((item) => item.id === deps.alertId);
  if (!currentAlert) {
    return {
      type: "expired",
      message: "Cảnh báo này đã được xử lý hoặc hết hiệu lực.",
    };
  }

  switch (currentAlert.action) {
    case "relogin":
      if (!currentAlert.accountId || !deps.hasCodexAccount(currentAlert.accountId)) {
        return {
          type: "missing_target",
          message: "Tài khoản mục tiêu không còn tồn tại.",
        };
      }
      return { type: "relogin", accountId: currentAlert.accountId };
    case "diagnose":
      return { type: "diagnose", accountId: currentAlert.accountId };
    case "pool":
      return { type: "pool" };
    case "retry": {
      const targetRun = latest.runs.find((r) => r.id === currentAlert.runId);
      if (!targetRun) {
        return {
          type: "missing_target",
          message: "Lượt đánh thức không còn tồn tại.",
        };
      }
      if (targetRun.retryable && latest.storage !== "unavailable") {
        return { type: "confirm_retry", run: targetRun };
      }
      return { type: "run_detail", run: targetRun };
    }
    case "detail": {
      const targetRun = latest.runs.find((r) => r.id === currentAlert.runId);
      if (!targetRun) {
        return {
          type: "missing_target",
          message: "Lượt đánh thức không còn tồn tại.",
        };
      }
      return { type: "run_detail", run: targetRun };
    }
  }
}

export function TodayScreen({
  snapshot,
  refreshTick = 0,
  initialTodayView = null,
  focusedAlertId = null,
  initialScheduleAccountId = null,
  onConsumeInitialScheduleAccount,
  onOpenDiagnostics,
  onOpenSwitchDetail,
  onTriggerCodexRelogin,
  onNavigateTab,
  onCommitSnapshot,
  onAlertsCountChange,
  onUnauthorized,
}: TodayScreenProps) {
  const [todayView, setTodayView] = useState<TodayView | null>(initialTodayView);
  const [loading, setLoading] = useState(initialTodayView === null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [scheduleDrawerOpen, setScheduleDrawerOpen] = useState(
    Boolean(initialScheduleAccountId),
  );
  const [scheduleFocusAccountId, setScheduleFocusAccountId] = useState<string | null>(
    initialScheduleAccountId,
  );
  const [scheduleTriggerEl, setScheduleTriggerEl] = useState<HTMLElement | null>(null);
  const [busyAlertId, setBusyAlertId] = useState<string | null>(null);
  const [confirmRetryRun, setConfirmRetryRun] = useState<{
    run: WakeupRun;
    triggerEl: HTMLElement | null;
  } | null>(null);
  const [retryingRunId, setRetryingRunId] = useState<string | null>(null);
  const [detailRun, setDetailRun] = useState<{
    run: WakeupRun;
    triggerEl: HTMLElement | null;
  } | null>(null);
  const [checkingQuotaSlotId, setCheckingQuotaSlotId] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const requestGuardRef = useRef(createStaleRequestGuard());
  const alertClickLockRef = useRef(false);
  const retryLockRef = useRef(false);
  const quotaCheckLockRef = useRef(false);
  const alertBtnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const lastLocalDateRef = useRef<string>(getMachineLocalDateString());

  useEffect(() => {
    mountedRef.current = true;
    const guard = requestGuardRef.current;
    return () => {
      mountedRef.current = false;
      guard.invalidate();
    };
  }, []);

  const slotNamesById = useMemo(
    () => new Map(snapshot.codexAccounts.map((a) => [a.id, a.name])),
    [snapshot.codexAccounts],
  );

  const fetchToday = useCallback(
    async (isBackground = false) => {
      const seq = requestGuardRef.current.next();
      if (!isBackground) {
        setRefreshing(true);
      }
      try {
        const view = await api.getToday();
        if (!mountedRef.current || !requestGuardRef.current.isCurrent(seq)) {
          return null;
        }
        setTodayView(view);
        setLoadError(null);
        setLoading(false);
        onAlertsCountChange?.(view.alerts.length);
        return view;
      } catch (err: unknown) {
        if (!mountedRef.current || !requestGuardRef.current.isCurrent(seq)) {
          return null;
        }
        const payload = extractErrorPayload(err);
        if (payload.code === "ERR_UNAUTHORIZED") {
          setTodayView(null);
          setLoading(false);
          setLoadError(mapOpsErrorToMessage(payload));
          onAlertsCountChange?.(0);
          onUnauthorized?.();
          return null;
        }
        setLoading(false);
        setLoadError(mapOpsErrorToMessage(payload));
        return null;
      } finally {
        if (mountedRef.current && requestGuardRef.current.isCurrent(seq)) {
          setRefreshing(false);
        }
      }
    },
    [onAlertsCountChange, onUnauthorized],
  );

  useEffect(() => {
    if (initialTodayView !== null && refreshTick === 0) {
      return;
    }
    void fetchToday(refreshTick > 0);
  }, [fetchToday, initialTodayView, refreshTick]);

  useEffect(() => {
    if (initialScheduleAccountId) {
      setScheduleFocusAccountId(initialScheduleAccountId);
      setScheduleDrawerOpen(true);
      onConsumeInitialScheduleAccount?.();
    }
  }, [initialScheduleAccountId, onConsumeInitialScheduleAccount]);

  useEffect(() => {
    if (!focusedAlertId || !todayView) return;
    const exists = todayView.alerts.some((a) => a.id === focusedAlertId);
    if (!exists) return;
    const btn = alertBtnRefs.current.get(focusedAlertId);
    if (btn) {
      btn.scrollIntoView?.({ block: "nearest" });
      btn.focus();
    }
  }, [focusedAlertId, todayView]);

  // 60s clock + midnight rollover reload without resetting open ScheduleDrawer
  useEffect(() => {
    const timer = window.setInterval(() => {
      const currentNow = Date.now();
      setNowMs(currentNow);
      const nextDate = getMachineLocalDateString(new Date(currentNow));
      if (nextDate !== lastLocalDateRef.current) {
        lastLocalDateRef.current = nextDate;
        void fetchToday(true);
      }
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [fetchToday]);

  const handleAlertClick = async (
    alert: OpsAlert,
    triggerEl: HTMLElement | null,
  ) => {
    if (alertClickLockRef.current) return;
    alertClickLockRef.current = true;
    setBusyAlertId(alert.id);
    setActionMessage(null);

    try {
      const outcome = await executeTodayAlertAction({
        alertId: alert.id,
        fetchLatestToday: () => fetchToday(true),
        hasCodexAccount: (accountId) =>
          snapshot.codexAccounts.some((a) => a.id === accountId),
      });
      if (!mountedRef.current || !outcome) return;

      switch (outcome.type) {
        case "expired":
        case "missing_target":
          setActionMessage(outcome.message);
          return;
        case "relogin":
          onTriggerCodexRelogin?.(outcome.accountId, triggerEl);
          return;
        case "diagnose":
          onOpenDiagnostics?.(outcome.accountId, triggerEl);
          return;
        case "pool":
          onNavigateTab?.("codex");
          return;
        case "confirm_retry":
          setConfirmRetryRun({ run: outcome.run, triggerEl });
          return;
        case "run_detail":
          setDetailRun({ run: outcome.run, triggerEl });
          return;
      }
    } finally {
      alertClickLockRef.current = false;
      if (mountedRef.current) {
        setBusyAlertId(null);
      }
    }
  };

  const handleRetryConfirm = async () => {
    if (!confirmRetryRun || retryLockRef.current) return;
    retryLockRef.current = true;
    const target = confirmRetryRun.run;
    setRetryingRunId(target.id);
    setActionMessage(null);
    try {
      await api.retryWakeup({ runId: target.id });
      if (!mountedRef.current) return;
      setConfirmRetryRun(null);
      await fetchToday(true);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onUnauthorized?.();
        return;
      }
      setActionMessage(mapOpsErrorToMessage(payload));
      setConfirmRetryRun(null);
      if (payload.code === "ERR_INVALID_STATE" || payload.code === "ERR_NOT_FOUND") {
        await fetchToday(true);
      }
    } finally {
      retryLockRef.current = false;
      if (mountedRef.current) {
        setRetryingRunId(null);
      }
    }
  };

  const handleRefreshSingleQuota = async (accountId: string) => {
    if (quotaCheckLockRef.current) return;
    quotaCheckLockRef.current = true;
    setCheckingQuotaSlotId(accountId);
    setActionMessage(null);
    try {
      const nextSnapshot = await api.refreshSingleAccount({
        toolId: "codex",
        accountId,
      });
      if (!mountedRef.current) return;
      onCommitSnapshot?.(nextSnapshot);
      await fetchToday(true);
    } catch (err: unknown) {
      if (!mountedRef.current) return;
      setActionMessage(
        mapErrorToMessage("refresh_single", extractErrorPayload(err)),
      );
    } finally {
      quotaCheckLockRef.current = false;
      if (mountedRef.current) {
        setCheckingQuotaSlotId(null);
      }
    }
  };

  if (loading && !todayView) {
    return (
      <div className="screen-root" data-testid="today-page">
        <div className="page-header">
          <div>
            <h1 className="page-title">Today</h1>
            <p className="page-subtitle">Đang tải trạng thái vận hành...</p>
          </div>
        </div>
        <div className="ops-skeleton-grid" aria-busy="true">
          <div className="card skeleton-row" />
          <div className="card skeleton-row" />
        </div>
      </div>
    );
  }

  const storageUnavailable = todayView?.storage === "unavailable";
  const storagePartial = todayView?.storage === "partial";
  const split = todayView
    ? splitTodayRuns(todayView.runs, todayView.localDate, todayView.zone)
    : { todayRuns: [], yesterdayRetryableRuns: [] };
  const readySlotsCount =
    todayView?.slots.filter((s) => s.eligible).length ?? snapshot.enabledPoolCount;
  const liveRuns = split.todayRuns.filter((r) => LIVE_RUN_STATUSES.has(r.status));
  const lastSuccessDisplay = todayView?.lastSuccessAt
    ? `${formatLocalDateTime(todayView.lastSuccessAt, todayView.zone)} (${formatDataAge(todayView.lastSuccessAt, nowMs).label})`
    : "Chưa có dữ liệu";

  return (
    <div className="screen-root ops-page" data-testid="today-page">
      <div className="page-header">
        <div>
          <h1 className="page-title">Today</h1>
          <p className="page-subtitle">
            {todayView
              ? `Ngày ${todayView.localDate} (${todayView.zone}) · Lưu trữ: ${formatStorageLabel(todayView.storage)}`
              : "Tổng quan vận hành Codex Local Proxy"}
          </p>
        </div>

        <div className="page-actions">
          <button
            type="button"
            className="btn"
            data-testid="today-diagnostics-btn"
            onClick={(e) => onOpenDiagnostics?.(null, e.currentTarget)}
          >
            <Stethoscope size={13} />
            <span>Chẩn đoán</span>
          </button>

          <button
            type="button"
            className="btn"
            data-testid="today-schedule-open-btn"
            disabled={!todayView || storageUnavailable}
            onClick={(e) => {
              setScheduleFocusAccountId(null);
              setScheduleTriggerEl(e.currentTarget);
              setScheduleDrawerOpen(true);
            }}
          >
            <CalendarClock size={13} />
            <span>Lịch đánh thức</span>
          </button>

          <button
            type="button"
            className="btn btn--primary"
            data-testid="today-refresh"
            disabled={refreshing}
            onClick={() => void fetchToday(false)}
          >
            <RefreshCw size={13} className={refreshing ? "spin" : undefined} />
            <span>Tải lại</span>
          </button>
        </div>
      </div>

      {loadError ? (
        <div className="inline-alert" role="alert" data-testid="today-error-banner">
          <AlertCircle size={15} />
          <span>
            {todayView
              ? `${loadError} Đang giữ bản đọc cuối (dữ liệu có thể đã cũ).`
              : loadError}
          </span>
        </div>
      ) : null}

      {actionMessage ? (
        <div className="inline-alert" role="alert" data-testid="today-action-banner">
          <AlertCircle size={15} />
          <span>{actionMessage}</span>
        </div>
      ) : null}

      {storagePartial ? (
        <div className="inline-alert inline-alert--warning" role="status">
          <AlertTriangle size={15} />
          <span>
            Kho telemetry đang ở trạng thái thiếu một phần mẫu (`partial`). Một số dữ liệu có thể bị
            gián đoạn trước khi ghi đĩa.
          </span>
        </div>
      ) : null}

      {storageUnavailable ? (
        <div
          className="inline-alert"
          role="alert"
          data-testid="today-storage-unavailable"
        >
          <AlertCircle size={15} />
          <span>
            Kho dữ liệu vận hành đang không khả dụng (`unavailable`). Thao tác lưu lịch và thử lại
            đã tạm khóa; bạn vẫn có thể chạy Chẩn đoán.
          </span>
        </div>
      ) : null}

      {todayView ? (
        <>
          {/* Summary strip */}
          <section className="ops-summary-grid" aria-label="Tóm tắt trạng thái">
            <div className="card ops-stat-card">
              <span className="ops-stat-label">Local Proxy</span>
              <strong className="ops-stat-value">
                {snapshot.proxyStatus.state === "running"
                  ? "Đang chạy"
                  : snapshot.proxyStatus.state === "errored"
                    ? "Lỗi khởi động"
                    : "Đang dừng"}
              </strong>
              <span className="ops-stat-sub mono tabular">
                {snapshot.proxyConfig.bindHost}:{snapshot.proxyConfig.port}
              </span>
            </div>

            <div className="card ops-stat-card">
              <span className="ops-stat-label">Slot đang phục vụ</span>
              <strong className="ops-stat-value">
                {snapshot.proxyStatus.servingAccountId
                  ? formatSlotLabel(snapshot.proxyStatus.servingAccountId, slotNamesById)
                  : "Chưa có slot"}
              </strong>
              <span className="ops-stat-sub tabular">
                {readySlotsCount}/{todayView.slots.length} slot sẵn sàng
              </span>
            </div>

            <div className="card ops-stat-card">
              <span className="ops-stat-label">Request thành công gần nhất</span>
              <strong className="ops-stat-value">{lastSuccessDisplay}</strong>
              <span className="ops-stat-sub">Chỉ tính request qua Local Proxy</span>
            </div>

            <div className="card ops-stat-card">
              <span className="ops-stat-label">Phục hồi</span>
              <strong className="ops-stat-value" data-testid="today-recovery-status">
                {formatRecoveryLabel(todayView.recovery)}
              </strong>
              <span className="ops-stat-sub">
                {liveRuns.length > 0
                  ? `${liveRuns.length} lượt đánh thức đang chạy`
                  : "Không có lượt đang chờ"}
              </span>
            </div>
          </section>

          {/* Active alerts */}
          {todayView.alerts.length > 0 ? (
            <section
              className="card ops-section"
              aria-label="Cảnh báo cần xử lý"
              data-testid="today-alerts-section"
            >
              <div className="ops-section-header">
                <h2 className="ops-section-title">Cảnh báo cần xử lý</h2>
                <span className="muted-text tabular">{todayView.alerts.length} cảnh báo mở</span>
              </div>
              <div className="ops-alert-list">
                {todayView.alerts.map((alert) => {
                  const slotLabel = alert.accountId
                    ? formatSlotLabel(alert.accountId, slotNamesById)
                    : null;
                  const copy = formatAlertCopy(alert.kind, slotLabel);
                  const isFocused = focusedAlertId === alert.id;
                  const isBusy = busyAlertId === alert.id;
                  return (
                    <div
                      key={alert.id}
                      className={`ops-alert-row ${isFocused ? "ops-alert-row--focused" : ""}`}
                      data-testid={`today-alert-${alert.id}`}
                    >
                      <div className="ops-alert-text">
                        <AlertTriangle size={15} />
                        <span>{copy.title}</span>
                      </div>
                      <button
                        ref={(el) => {
                          if (el) {
                            alertBtnRefs.current.set(alert.id, el);
                          } else {
                            alertBtnRefs.current.delete(alert.id);
                          }
                        }}
                        type="button"
                        className="btn btn--sm btn--primary"
                        data-testid={`alert-action-${alert.id}`}
                        aria-label={`${copy.actionLabel}: ${copy.title}`}
                        disabled={isBusy}
                        onClick={(e) => void handleAlertClick(alert, e.currentTarget)}
                      >
                        {isBusy ? "Đang kiểm tra..." : copy.actionLabel}
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          ) : null}

          {/* Yesterday retryable runs after midnight */}
          {split.yesterdayRetryableRuns.length > 0 ? (
            <section
              className="card ops-section ops-yesterday-card"
              aria-label="Hôm qua còn thời gian thử lại"
              data-testid="yesterday-retryable-section"
            >
              <div className="ops-section-header">
                <h2 className="ops-section-title">Hôm qua · còn thời gian thử lại</h2>
                <span className="muted-text">Không cộng vào số lượt ngày hôm nay</span>
              </div>
              <div className="ops-run-list">
                {split.yesterdayRetryableRuns.map((run) => {
                  const slotLabel = formatSlotLabel(run.accountId, slotNamesById);
                  const timeLabel = formatLocalDateTime(run.dueAt, todayView.zone);
                  return (
                    <div key={run.id} className="ops-run-row" data-testid={`run-row-${run.id}`}>
                      <div className="ops-run-main">
                        <span className="mono tabular">{timeLabel}</span>
                        <strong>{slotLabel}</strong>
                        <span className="status-pill status-pill--warn">
                          {formatRunStatusLabel(run.status)}
                        </span>
                        {run.reason ? (
                          <span className="muted-text">{formatRunReasonLabel(run.reason)}</span>
                        ) : null}
                      </div>
                      <button
                        type="button"
                        className="btn btn--sm btn--primary"
                        data-testid={`wake-retry-${run.id}`}
                        aria-label={`Thử lại lượt ${timeLabel} cho ${slotLabel}`}
                        disabled={storageUnavailable || retryingRunId === run.id}
                        onClick={(e) =>
                          setConfirmRetryRun({ run, triggerEl: e.currentTarget })
                        }
                      >
                        Thử lại
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          ) : null}

          {/* Slot quota & provider resets vs User schedules */}
          <section className="card ops-section" aria-label="Quota slot và mốc reset">
            <div className="ops-section-header">
              <h2 className="ops-section-title">Quota theo slot &amp; mốc reset do provider báo</h2>
              <span className="muted-text">Độc lập với lịch đánh thức do bạn đặt</span>
            </div>

            {todayView.slots.length === 0 ? (
              <div className="ops-empty-card">Chưa có dữ liệu slot Codex.</div>
            ) : (
              <div className="ops-slot-grid">
                {todayView.slots.map((slot) => {
                  const slotLabel = formatSlotLabel(slot.accountId, slotNamesById);
                  const age = formatDataAge(slot.observedAt, nowMs);
                  return (
                    <div key={slot.accountId} className="ops-slot-card">
                      <div className="ops-slot-top">
                        <div>
                          <strong>{slotLabel}</strong>
                          <span className="ops-slot-badges">
                            {slot.serving ? (
                              <span className="status-pill status-pill--ok">Serving</span>
                            ) : null}
                            {slot.eligible ? (
                              <span className="status-pill status-pill--info">Sẵn sàng</span>
                            ) : (
                              <span className="status-pill status-pill--warn">
                                {slot.reason ? formatRunReasonLabel(slot.reason) : "Chưa sẵn sàng"}
                              </span>
                            )}
                          </span>
                        </div>
                        <button
                          type="button"
                          className="btn btn--sm"
                          data-testid={`today-check-quota-${slot.accountId}`}
                          aria-label={`Đọc quota cho ${slotLabel}`}
                          disabled={checkingQuotaSlotId === slot.accountId}
                          onClick={() => void handleRefreshSingleQuota(slot.accountId)}
                        >
                          {checkingQuotaSlotId === slot.accountId ? "Đang đọc..." : "Đọc quota"}
                        </button>
                      </div>

                      <div className="ops-slot-metrics tabular">
                        <span>5h: {formatOpsPercent(slot.fiveHour.remainingPct)}</span>
                        <span>Tuần: {formatOpsPercent(slot.weekly.remainingPct)}</span>
                        <span className={age.stale ? "ops-stale-tag" : "muted-text"}>
                          Tuổi dữ liệu: {age.label}
                          {age.stale ? " (Dữ liệu cũ)" : ""}
                        </span>
                      </div>

                      <div className="ops-slot-resets muted-text">
                        <span>
                          Mốc reset do provider báo · 5h:{" "}
                          {slot.fiveHour.resetAt
                            ? formatLocalDateTime(slot.fiveHour.resetAt, todayView.zone)
                            : "—"}
                        </span>
                        <span>
                          Tuần:{" "}
                          {slot.weekly.resetAt
                            ? formatLocalDateTime(slot.weekly.resetAt, todayView.zone)
                            : "—"}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Timeline: User schedules + Today runs */}
          <section className="card ops-section" aria-label="Lịch trình và lượt hôm nay">
            <div className="ops-section-header">
              <h2 className="ops-section-title">Lịch người dùng đặt &amp; lượt chạy hôm nay</h2>
              <div aria-live="polite" className="muted-text" data-testid="today-live-status">
                {liveRuns.length > 0
                  ? `${liveRuns.length} lượt đang xử lý (${formatRunStatusLabel(liveRuns[0].status)})`
                  : `${split.todayRuns.length} lượt trong ngày`}
              </div>
            </div>

            {todayView.rules.length === 0 ? (
              <div className="ops-empty-card" data-testid="today-empty-schedule">
                <span>
                  Chưa có lịch đánh thức nào được cài đặt. Bạn vẫn có thể theo dõi quota ở trên hoặc
                  tạo lịch mới.
                </span>
                <button
                  type="button"
                  className="btn btn--sm btn--primary"
                  data-testid="today-empty-add-schedule-btn"
                  disabled={storageUnavailable}
                  onClick={(e) => {
                    setScheduleFocusAccountId(null);
                    setScheduleTriggerEl(e.currentTarget);
                    setScheduleDrawerOpen(true);
                  }}
                >
                  Thêm lịch ngay
                </button>
              </div>
            ) : (
              <div className="ops-upcoming-list">
                {todayView.upcoming.length === 0 ? (
                  <div className="muted-text">
                    Không còn lượt sắp chạy nào còn lại trong khung tiếp theo hôm nay.
                  </div>
                ) : (
                  todayView.upcoming.map((occ) => (
                    <div
                      key={`${occ.ruleId}-${occ.dueAt}`}
                      className="ops-run-row"
                      data-testid={`upcoming-${occ.ruleId}`}
                    >
                      <div className="ops-run-main">
                        <span className="mono tabular">{formatLocalTime(occ.dueAt, todayView.zone)}</span>
                        <strong>{formatSlotLabel(occ.accountId, slotNamesById)}</strong>
                        <span className="status-pill status-pill--info">Lịch người dùng đặt</span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {split.todayRuns.length > 0 ? (
              <div className="ops-run-list">
                {split.todayRuns.map((run) => {
                  const slotLabel = formatSlotLabel(run.accountId, slotNamesById);
                  const timeLabel = formatLocalTime(run.dueAt, todayView.zone);
                  return (
                    <div key={run.id} className="ops-run-row" data-testid={`run-row-${run.id}`}>
                      <div className="ops-run-main">
                        <span className="mono tabular">{timeLabel}</span>
                        <strong>{slotLabel}</strong>
                        <span className="status-pill">{formatRunStatusLabel(run.status)}</span>
                        {run.reason ? (
                          <span className="muted-text">{formatRunReasonLabel(run.reason)}</span>
                        ) : null}
                      </div>
                      <div className="ops-run-actions">
                        {run.status === "unconfirmed" ? (
                          <button
                            type="button"
                            className="btn btn--sm"
                            data-testid={`wake-check-quota-${run.id}`}
                            aria-label={`Kiểm tra quota sau lượt ${timeLabel} cho ${slotLabel}`}
                            disabled={checkingQuotaSlotId === run.accountId}
                            onClick={() => void handleRefreshSingleQuota(run.accountId)}
                          >
                            Kiểm tra quota
                          </button>
                        ) : null}
                        {run.retryable ? (
                          <button
                            type="button"
                            className="btn btn--sm btn--primary"
                            data-testid={`wake-retry-${run.id}`}
                            aria-label={`Thử lại lượt ${timeLabel} cho ${slotLabel}`}
                            disabled={storageUnavailable || retryingRunId === run.id}
                            onClick={(e) =>
                              setConfirmRetryRun({ run, triggerEl: e.currentTarget })
                            }
                          >
                            Thử lại
                          </button>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : null}
          </section>

          {/* Recent switches (up to 50) */}
          <section
            className="card ops-section"
            aria-label="Chuyển slot gần đây hôm nay"
            data-testid="today-switches"
          >
            <div className="ops-section-header">
              <h2 className="ops-section-title">
                Chuyển slot hôm nay ({todayView.recent.length})
              </h2>
              <span className="muted-text">Phân biệt đổi serving và đổi thực tế cùng phiên</span>
            </div>

            {todayView.recent.length === 0 ? (
              <div className="ops-empty-card">Chưa có dữ liệu chuyển slot trong hôm nay.</div>
            ) : (
              <div className="ops-switch-list">
                {todayView.recent.slice(0, 50).map((sw) => {
                  const swTime = formatLocalTime(sw.at, todayView.zone);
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
                        <span className="muted-text">({formatSwitchReasonLabel(sw.reason)})</span>
                      </div>
                      <button
                        type="button"
                        className="btn btn--sm"
                        data-testid={`today-switch-${sw.id}`}
                        aria-label={`Xem chi tiết chuyển slot lúc ${swTime}: ${fromLabel} sang ${toLabel}`}
                        onClick={(e) => onOpenSwitchDetail?.(sw.id, e.currentTarget)}
                      >
                        <Activity size={12} />
                        <span>Chi tiết</span>
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      ) : null}

      {scheduleDrawerOpen && todayView ? (
        <ScheduleDrawer
          todayView={todayView}
          accounts={snapshot.codexAccounts}
          focusAccountId={scheduleFocusAccountId}
          returnFocusElement={scheduleTriggerEl}
          onSaved={(next) => {
            setTodayView(next);
            onAlertsCountChange?.(next.alerts.length);
          }}
          onUnauthorized={onUnauthorized}
          onClose={() => {
            setScheduleDrawerOpen(false);
            setScheduleFocusAccountId(null);
          }}
        />
      ) : null}

      {confirmRetryRun ? (
        <Modal
          title="Xác nhận thử lại lượt đánh thức"
          subtitle={formatSlotLabel(confirmRetryRun.run.accountId, slotNamesById)}
          testId="wake-retry-confirm-modal"
          closeDisabled={retryingRunId === confirmRetryRun.run.id}
          returnFocusElement={confirmRetryRun.triggerEl}
          onClose={() => setConfirmRetryRun(null)}
          footer={
            <>
              <button
                type="button"
                className="btn"
                disabled={retryingRunId === confirmRetryRun.run.id}
                onClick={() => setConfirmRetryRun(null)}
              >
                Hủy
              </button>
              <button
                type="button"
                className="btn btn--primary"
                data-testid="wake-retry-confirm-btn"
                disabled={retryingRunId === confirmRetryRun.run.id}
                onClick={() => void handleRetryConfirm()}
              >
                {retryingRunId === confirmRetryRun.run.id ? "Đang gửi..." : "Xác nhận thử lại"}
              </button>
            </>
          }
        >
          <p>
            Chỉ thử lại được tối đa 1 lần trong vòng 5 phút cho lỗi trước khi gửi. Thao tác này có
            thể mở cửa sổ 5 giờ mới và tiêu tốn quota nếu thành công.
          </p>
        </Modal>
      ) : null}

      {detailRun ? (
        <Modal
          title="Chi tiết lượt đánh thức"
          subtitle={formatSlotLabel(detailRun.run.accountId, slotNamesById)}
          testId="wake-detail-modal"
          returnFocusElement={detailRun.triggerEl}
          onClose={() => setDetailRun(null)}
          footer={
            <button
              type="button"
              className="btn btn--primary"
              onClick={() => setDetailRun(null)}
            >
              Đóng
            </button>
          }
        >
          <div className="ops-kv-list">
            <div>
              <strong>Giờ hẹn:</strong> {formatLocalDateTime(detailRun.run.dueAt, todayView?.zone)}
            </div>
            <div>
              <strong>Trạng thái:</strong> {formatRunStatusLabel(detailRun.run.status)}
            </div>
            <div>
              <strong>Lý do:</strong>{" "}
              {detailRun.run.reason ? formatRunReasonLabel(detailRun.run.reason) : "—"}
            </div>
            <div>
              <strong>Cho phép thử lại:</strong> {detailRun.run.retryable ? "Có" : "Không"}
            </div>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
