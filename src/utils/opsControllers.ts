import { extractErrorPayload } from "../tauri";
import type {
  AssistanceKind,
  AssistancePreview,
  AssistanceQuery,
  ErrorCode,
  ErrorPayload,
  OpsCounter,
  ScheduleRule,
  ScheduleWriteRequest,
  SwitchEvent,
  TodayView,
  UsageGroup,
  WakeupRun,
} from "../types";
import { mapOpsErrorToMessage } from "./opsFormat";
import { normalizeScheduleRulesForSave, validateScheduleRules } from "./opsValidation";

export function registerModalElement<T>(stack: T[], element: T): void {
  stack.push(element);
}

export function unregisterModalElement<T>(stack: T[], element: T): void {
  const idx = stack.lastIndexOf(element);
  if (idx >= 0) {
    stack.splice(idx, 1);
  }
}

export function isTopModalElement<T>(stack: readonly T[], element: T): boolean {
  return stack.length === 0 || stack[stack.length - 1] === element;
}

export interface FocusableCandidateLike {
  isConnected: boolean;
  disabled?: boolean;
  isBodyOrRoot?: boolean;
}

export function isFocusableCandidate<T extends FocusableCandidateLike>(
  candidate: T | null | undefined,
): candidate is T {
  if (
    !candidate ||
    !candidate.isConnected ||
    candidate.isBodyOrRoot ||
    candidate.disabled
  ) {
    return false;
  }
  return true;
}

export function pickModalRestoreTarget<T>(
  candidates: ReadonlyArray<T | null | undefined>,
  isEligible: (candidate: T | null | undefined) => candidate is T,
): T | null {
  for (const candidate of candidates) {
    if (isEligible(candidate)) {
      return candidate;
    }
  }
  return null;
}

export type FocusedAlertDecision = "wait" | "focus" | "consume_missing";

export function decideFocusedAlertEffect(params: {
  focusedAlertId: string | null;
  consumedAlertId: string | null;
  hasBlockingModal: boolean;
  todayView: Pick<TodayView, "alerts"> | null;
  appliedRefreshTick: number;
  requiredRefreshTick: number;
}): FocusedAlertDecision {
  if (
    !params.focusedAlertId ||
    params.consumedAlertId === params.focusedAlertId ||
    params.hasBlockingModal ||
    !params.todayView
  ) {
    return "wait";
  }
  if (params.todayView.alerts.some((a) => a.id === params.focusedAlertId)) {
    return "focus";
  }
  if (params.appliedRefreshTick < params.requiredRefreshTick) {
    return "wait";
  }
  return "consume_missing";
}

export interface SubmitScheduleDraftDeps {
  baseRevision: OpsCounter;
  conflictRevision: OpsCounter | null;
  draftRules: readonly ScheduleRule[];
  validAccountIds: ReadonlySet<string>;
  saveSchedule: (req: ScheduleWriteRequest) => Promise<TodayView>;
  getToday: () => Promise<TodayView>;
}

export type SubmitScheduleDraftResult =
  | { status: "saved"; nextToday: TodayView }
  | {
      status: "validation_error";
      message: string;
      fieldSelector: string;
      ruleId?: string;
    }
  | { status: "conflict"; message: string; freshToday: TodayView | null }
  | { status: "unauthorized" }
  | { status: "error"; message: string; code: ErrorCode; freshToday: TodayView | null };

export async function submitScheduleDraft(
  deps: SubmitScheduleDraftDeps,
): Promise<SubmitScheduleDraftResult> {
  const normalizedRules = normalizeScheduleRulesForSave(deps.draftRules);
  const validation = validateScheduleRules(normalizedRules, deps.validAccountIds);
  if (!validation.ok) {
    return {
      status: "validation_error",
      message: validation.message,
      fieldSelector: validation.fieldSelector,
      ruleId: validation.ruleId,
    };
  }

  const expectedRevision =
    deps.conflictRevision !== null ? deps.conflictRevision : deps.baseRevision;

  try {
    const nextToday = await deps.saveSchedule({
      expectedRevision,
      rules: normalizedRules,
    });
    return { status: "saved", nextToday };
  } catch (err: unknown) {
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      return { status: "unauthorized" };
    }
    if (payload.code === "ERR_CONFLICT") {
      let freshToday: TodayView | null = null;
      try {
        freshToday = await deps.getToday();
      } catch (refreshErr: unknown) {
        if (extractErrorPayload(refreshErr).code === "ERR_UNAUTHORIZED") {
          return { status: "unauthorized" };
        }
        // Keep draft intact even if conflict refresh fails
      }
      return {
        status: "conflict",
        message: mapOpsErrorToMessage(payload),
        freshToday,
      };
    }
    let freshToday: TodayView | null = null;
    if (payload.code === "ERR_INVALID_STATE") {
      try {
        freshToday = await deps.getToday();
      } catch (refreshErr: unknown) {
        if (extractErrorPayload(refreshErr).code === "ERR_UNAUTHORIZED") {
          return { status: "unauthorized" };
        }
        // Non-fatal
      }
    }
    return {
      status: "error",
      message: mapOpsErrorToMessage(payload),
      code: payload.code,
      freshToday,
    };
  }
}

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

export async function runAskAiPreview(deps: {
  kind: AssistanceKind;
  accountId: string | null;
  seq: number;
  getCurrentSeq: () => number;
  prepareAssistance: (req: AssistanceQuery) => Promise<AssistancePreview>;
}): Promise<
  | { status: "stale" }
  | { status: "ok"; preview: AssistancePreview }
  | { status: "unauthorized"; message: string }
  | { status: "error"; message: string }
> {
  try {
    const preview = await deps.prepareAssistance({
      kind: deps.kind,
      accountId: deps.accountId,
    });
    if (deps.getCurrentSeq() !== deps.seq) {
      return { status: "stale" };
    }
    return { status: "ok", preview };
  } catch (err: unknown) {
    if (deps.getCurrentSeq() !== deps.seq) {
      return { status: "stale" };
    }
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      return { status: "unauthorized", message: mapOpsErrorToMessage(payload) };
    }
    return { status: "error", message: mapOpsErrorToMessage(payload) };
  }
}

export function mergeObservedModels(
  prev: readonly string[],
  byModel: readonly UsageGroup[],
): readonly string[] {
  const nextSet = new Set(prev);
  let changed = false;
  for (const grp of byModel) {
    if (grp.key && grp.key !== "unknown" && !nextSet.has(grp.key)) {
      nextSet.add(grp.key);
      changed = true;
    }
  }
  if (!changed) {
    return prev;
  }
  return Array.from(nextSet).sort();
}

export function mergePaginatedSwitches(
  prev: readonly SwitchEvent[],
  next: readonly SwitchEvent[],
): SwitchEvent[] {
  const seen = new Set(prev.map((sw) => sw.id));
  const merged = [...prev];
  for (const item of next) {
    if (!seen.has(item.id)) {
      seen.add(item.id);
      merged.push(item);
    }
  }
  return merged;
}

export function computePostClearFilters(
  currentAccountFilter: string,
  validAccountIds: ReadonlySet<string>,
): { modelFilter: ""; accountFilter: string } {
  return {
    modelFilter: "",
    accountFilter:
      currentAccountFilter && validAccountIds.has(currentAccountFilter)
        ? currentAccountFilter
        : "",
  };
}

export interface ClearTelemetryFlowDeps {
  currentAccountFilter: string;
  validAccountIds: ReadonlySet<string>;
  isCurrentRangeValid: boolean;
  acquireLock: () => boolean;
  releaseLock: () => void;
  setClearing: (clearing: boolean) => void;
  clearError: () => void;
  clearTelemetry: () => Promise<unknown>;
  applyPostClearReset: (reset: {
    modelFilter: "";
    accountFilter: string;
    resetRangeToToday: boolean;
  }) => void;
  reloadUsage: (opts: {
    accountId: string | null;
    model: null;
    resetRangeToToday: boolean;
  }) => Promise<unknown>;
  finishAndClose: () => void;
  onUnauthorized: (payload: ErrorPayload) => void;
  onError: (message: string) => void;
}

export async function executeClearTelemetryFlow(
  deps: ClearTelemetryFlowDeps,
): Promise<{ status: "locked" | "ok" | "unauthorized" | "error" }> {
  if (!deps.acquireLock()) {
    return { status: "locked" };
  }
  deps.setClearing(true);
  deps.clearError();
  let closeHandled = false;
  try {
    await deps.clearTelemetry();
    const nextFilters = computePostClearFilters(
      deps.currentAccountFilter,
      deps.validAccountIds,
    );
    const resetRangeToToday = !deps.isCurrentRangeValid;
    deps.applyPostClearReset({
      ...nextFilters,
      resetRangeToToday,
    });
    await deps.reloadUsage({
      accountId: nextFilters.accountFilter || null,
      model: null,
      resetRangeToToday,
    });
    closeHandled = true;
    deps.releaseLock();
    deps.finishAndClose();
    return { status: "ok" };
  } catch (err: unknown) {
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      deps.onUnauthorized(payload);
      return { status: "unauthorized" };
    }
    deps.onError(mapOpsErrorToMessage(payload));
    return { status: "error" };
  } finally {
    if (!closeHandled) {
      deps.releaseLock();
      deps.setClearing(false);
    }
  }
}

export type UsageClearPhase = "idle" | "clearing" | "reloading";

export type UsageAutoFetchDecision =
  | { action: "ignore_clearing" }
  | { action: "skip_post_clear_filter"; clearSkipKey: true }
  | { action: "defer_refresh_after_clear"; clearSkipKey: boolean }
  | { action: "skip_initial" }
  | { action: "fetch"; clearSkipKey: true };

export function decideUsageAutoFetch(params: {
  clearingPhase: UsageClearPhase;
  filterKey: string;
  skipEffectFilterKey: string | null;
  refreshTick: number;
  lastHandledRefreshTick: number;
  initialUsageViewPresent: boolean;
}): UsageAutoFetchDecision {
  if (params.clearingPhase === "clearing") {
    return { action: "ignore_clearing" };
  }
  if (params.clearingPhase === "reloading") {
    if (params.refreshTick > params.lastHandledRefreshTick) {
      return {
        action: "defer_refresh_after_clear",
        clearSkipKey: params.skipEffectFilterKey === params.filterKey,
      };
    }
    return { action: "skip_post_clear_filter", clearSkipKey: true };
  }
  if (
    params.skipEffectFilterKey !== null &&
    params.skipEffectFilterKey === params.filterKey &&
    params.lastHandledRefreshTick === params.refreshTick
  ) {
    return { action: "skip_post_clear_filter", clearSkipKey: true };
  }
  if (params.initialUsageViewPresent && params.refreshTick === 0) {
    return { action: "skip_initial" };
  }
  return { action: "fetch", clearSkipKey: true };
}

export type WindowRole = "tray" | "main" | "unauthorized";

export function resolveWindowRole(
  isTauri: boolean,
  hash: string,
  tauriLabel: unknown,
): WindowRole {
  if (!isTauri) {
    return hash === "#tray" ? "tray" : "main";
  }
  if (tauriLabel === "tray") {
    return "tray";
  }
  if (tauriLabel === "main") {
    return "main";
  }
  return "unauthorized";
}

export function querySelectorSafe(
  container: ParentNode | null | undefined,
  selector: string,
): HTMLElement | null {
  if (!container) return null;
  try {
    return container.querySelector<HTMLElement>(selector);
  } catch {
    return null;
  }
}
