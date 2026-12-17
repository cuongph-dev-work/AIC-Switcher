import { useEffect, useMemo, useRef, useState } from "react";
import { AlertCircle, Plus, RefreshCw, Trash2 } from "lucide-react";
import { Modal } from "./Modal";
import { api, extractErrorPayload } from "../tauri";
import type {
  CodexAccount,
  ErrorCode,
  OpsCounter,
  ScheduleRule,
  ScheduleWriteRequest,
  TodayView,
} from "../types";
import {
  DAY_SHORT_LABELS,
  formatDaysLabel,
  mapOpsErrorToMessage,
} from "../utils/opsFormat";
import {
  createEmptyScheduleRule,
  normalizeScheduleRulesForSave,
  validateScheduleRules,
} from "../utils/opsValidation";

interface ScheduleDrawerProps {
  todayView: TodayView;
  accounts: readonly CodexAccount[];
  focusAccountId?: string | null;
  returnFocusElement?: HTMLElement | null;
  onSaved: (nextToday: TodayView) => void;
  onUnauthorized?: () => void;
  onClose: () => void;
}

type ConfirmAction =
  | { kind: "enable"; rule: ScheduleRule; triggerEl: HTMLElement | null }
  | { kind: "remove"; rule: ScheduleRule; triggerEl: HTMLElement | null }
  | null;

const ISO_DAYS = [1, 2, 3, 4, 5, 6, 7] as const;

function cloneRules(rules: readonly ScheduleRule[]): ScheduleRule[] {
  return rules.map((r) => ({ ...r, days: [...r.days] }));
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
    const matchedRule = normalizedRules.find(
      (r) =>
        validation.fieldSelector.includes(r.id),
    );
    return {
      status: "validation_error",
      message: validation.message,
      fieldSelector: validation.fieldSelector,
      ruleId: matchedRule?.id,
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
      } catch {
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
      } catch {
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

export function ScheduleDrawer({
  todayView,
  accounts,
  focusAccountId = null,
  returnFocusElement,
  onSaved,
  onUnauthorized,
  onClose,
}: ScheduleDrawerProps) {
  const [draftRules, setDraftRules] = useState<ScheduleRule[]>(() =>
    cloneRules(todayView.rules),
  );
  const [draftDirty, setDraftDirty] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [conflictSnapshot, setConflictSnapshot] = useState<TodayView | null>(
    null,
  );
  const [confirmAction, setConfirmAction] = useState<ConfirmAction>(null);

  const drawerRootRef = useRef<HTMLDivElement>(null);
  const addRuleBtnRef = useRef<HTMLButtonElement>(null);
  const savingRef = useRef(false);
  const mountedRef = useRef(true);
  // Track the revision our draft was branched from; never overwrite with background refreshes while dirty!
  const baseRevisionRef = useRef<OpsCounter>(todayView.revision);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const storageUnavailable = todayView.storage === "unavailable";

  useEffect(() => {
    if (!draftDirty && todayView.revision !== baseRevisionRef.current) {
      setDraftRules(cloneRules(todayView.rules));
      baseRevisionRef.current = todayView.revision;
    }
  }, [draftDirty, todayView.revision, todayView.rules]);

  const validAccountIds = useMemo(
    () => new Set(accounts.map((a) => a.id)),
    [accounts],
  );

  const slotNameById = useMemo(
    () => new Map(accounts.map((a) => [a.id, a.name])),
    [accounts],
  );

  const defaultAccountId = useMemo(() => {
    if (focusAccountId && validAccountIds.has(focusAccountId)) {
      return focusAccountId;
    }
    return accounts[0]?.id ?? "";
  }, [accounts, focusAccountId, validAccountIds]);

  const markDirty = (updater: (prev: ScheduleRule[]) => ScheduleRule[]) => {
    setDraftDirty(true);
    setFormError(null);
    setDraftRules((prev) => updater(prev));
  };

  const handleAddRule = () => {
    if (storageUnavailable || savingRef.current || !defaultAccountId) return;
    const rule = createEmptyScheduleRule(defaultAccountId);
    setEditingRuleId(rule.id);
    markDirty((prev) => [...prev, rule]);
  };

  const handleToggleDay = (ruleId: string, day: number) => {
    markDirty((prev) =>
      prev.map((rule) => {
        if (rule.id !== ruleId) return rule;
        const exists = rule.days.includes(day);
        const days = exists
          ? rule.days.filter((d) => d !== day)
          : [...rule.days, day].sort((a, b) => a - b);
        return { ...rule, days };
      }),
    );
  };

  const applyEnableRule = (ruleId: string, enabled: boolean) => {
    markDirty((prev) =>
      prev.map((rule) => (rule.id === ruleId ? { ...rule, enabled } : rule)),
    );
  };

  const applyRemoveRule = (ruleId: string) => {
    markDirty((prev) => prev.filter((rule) => rule.id !== ruleId));
    if (editingRuleId === ruleId) {
      setEditingRuleId(null);
    }
  };

  const handleSave = async () => {
    if (savingRef.current || storageUnavailable) return;

    savingRef.current = true;
    setSaving(true);
    setFormError(null);

    try {
      const outcome = await submitScheduleDraft({
        baseRevision: baseRevisionRef.current,
        conflictRevision: conflictSnapshot?.revision ?? null,
        draftRules,
        validAccountIds,
        saveSchedule: api.saveSchedule,
        getToday: api.getToday,
      });
      if (!mountedRef.current) return;

      if (outcome.status === "validation_error") {
        setFormError(outcome.message);
        if (outcome.ruleId) {
          setEditingRuleId(outcome.ruleId);
        }
        requestAnimationFrame(() => {
          const target = drawerRootRef.current?.querySelector<HTMLElement>(
            outcome.fieldSelector,
          );
          target?.focus();
        });
        return;
      }

      if (outcome.status === "unauthorized") {
        onUnauthorized?.();
        onClose();
        return;
      }

      if (outcome.status === "saved") {
        setDraftDirty(false);
        setConflictSnapshot(null);
        baseRevisionRef.current = outcome.nextToday.revision;
        onSaved(outcome.nextToday);
        onClose();
        return;
      }

      if (outcome.status === "conflict") {
        setFormError(outcome.message);
        if (outcome.freshToday) {
          setConflictSnapshot(outcome.freshToday);
          onSaved(outcome.freshToday);
        }
        return;
      }

      setFormError(outcome.message);
      if (outcome.freshToday) {
        onSaved(outcome.freshToday);
      }
    } finally {
      savingRef.current = false;
      if (mountedRef.current) {
        setSaving(false);
      }
    }
  };

  return (
    <>
      <Modal
        title="Lịch đánh thức tự động"
        subtitle={`Múi giờ máy: ${todayView.zone} · Áp dụng từ phút tiếp theo`}
        testId="schedule-drawer"
        variant="drawer"
        closeDisabled={saving}
        closeOnBackdrop={!saving && !confirmAction}
        returnFocusElement={returnFocusElement}
        onClose={() => {
          if (!saving) onClose();
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              data-testid="schedule-close-btn"
              disabled={saving}
              onClick={onClose}
            >
              Đóng
            </button>
            <button
              type="button"
              className="btn btn--primary"
              data-testid="schedule-save"
              disabled={saving || storageUnavailable}
              onClick={() => void handleSave()}
            >
              {saving ? "Đang lưu..." : "Lưu lịch"}
            </button>
          </>
        }
      >
        <div ref={drawerRootRef} className="schedule-drawer-body">
          <div className="ops-note-box">
            <strong>Chính sách lịch đánh thức:</strong> Hệ thống chạy theo giờ địa phương{" "}
            <span className="mono">{todayView.zone}</span>, chỉ kích hoạt từ phút tiếp theo sau
            khi lưu và <strong>không chạy bù</strong> các lượt bị lỡ khi máy ngủ hoặc ngoại tuyến.
            Lịch mới khởi tạo ở trạng thái tắt.
          </div>

          {storageUnavailable ? (
            <div className="inline-alert" role="alert">
              <AlertCircle size={14} />
              <span>
                Kho telemetry/lịch không khả dụng (`unavailable`). Đang khóa thao tác lưu lịch.
              </span>
            </div>
          ) : null}

          {focusAccountId ? (
            <div className="ops-focus-chip" data-testid="schedule-focus-slot">
              Đang lọc gợi ý cho slot:{" "}
              <strong>{slotNameById.get(focusAccountId) ?? "Slot đã xóa"}</strong>
            </div>
          ) : null}

          {conflictSnapshot ? (
            <div
              className="inline-alert ops-conflict-box"
              role="alert"
              data-testid="schedule-conflict-banner"
            >
              <AlertCircle size={15} />
              <div className="ops-conflict-content">
                <p>
                  Dữ liệu lịch trên hệ thống đã thay đổi (phiên bản mới:{" "}
                  <span className="mono">{String(conflictSnapshot.revision)}</span>, có{" "}
                  {conflictSnapshot.rules.length} lịch). Bản nháp hiện tại của bạn vẫn được giữ
                  nguyên để bạn đối chiếu.
                </p>
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="schedule-conflict-reload"
                  disabled={saving}
                  onClick={() => {
                    setDraftRules(cloneRules(conflictSnapshot.rules));
                    baseRevisionRef.current = conflictSnapshot.revision;
                    setDraftDirty(false);
                    setConflictSnapshot(null);
                    setFormError(null);
                  }}
                >
                  <RefreshCw size={12} />
                  <span>Nạp bản mới (bỏ nháp)</span>
                </button>
              </div>
            </div>
          ) : null}

          <div className="schedule-toolbar">
            <span className="muted-text tabular">
              {draftRules.length}/100 lịch
              {draftDirty ? " · Có thay đổi chưa lưu" : ""}
            </span>
            <button
              ref={addRuleBtnRef}
              type="button"
              className="btn btn--sm"
              data-testid="schedule-add"
              disabled={
                saving ||
                storageUnavailable ||
                accounts.length === 0 ||
                draftRules.length >= 100
              }
              onClick={handleAddRule}
            >
              <Plus size={13} />
              <span>Thêm lịch</span>
            </button>
          </div>

          {draftRules.length === 0 ? (
            <div className="ops-empty-card" data-testid="schedule-empty-list">
              Chưa có lịch đánh thức nào trong bản nháp. Nhấn &quot;Thêm lịch&quot; để tạo lịch
              (mặc định tắt).
            </div>
          ) : (
            <div className="schedule-rule-list">
              {draftRules.map((rule) => {
                const isFocusedSlot = focusAccountId === rule.accountId;
                const isEditing = editingRuleId === rule.id;
                const slotMissing = !validAccountIds.has(rule.accountId);
                const slotDisplay = slotMissing
                  ? `Slot đã xóa (${rule.accountId})`
                  : (slotNameById.get(rule.accountId) ?? rule.accountId);

                return (
                  <div
                    key={rule.id}
                    className={`schedule-rule-card ${isFocusedSlot ? "schedule-rule-card--highlight" : ""}`}
                    data-testid={`schedule-rule-${rule.id}`}
                  >
                    <div className="schedule-rule-summary">
                      <div className="schedule-rule-summary-main">
                        <strong>{slotDisplay}</strong>
                        <span className="mono tabular">{rule.time}</span>
                        <span className="muted-text">{formatDaysLabel(rule.days)}</span>
                      </div>

                      <div className="schedule-rule-actions">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          aria-label={`Bật hoặc tắt lịch ${rule.time} cho ${slotDisplay}`}
                          className={`switch ${rule.enabled ? "switch--on" : ""}`}
                          data-testid={`schedule-enable-${rule.id}`}
                          disabled={saving || storageUnavailable}
                          onClick={(e) => {
                            if (rule.enabled) {
                              applyEnableRule(rule.id, false);
                            } else {
                              setConfirmAction({
                                kind: "enable",
                                rule,
                                triggerEl: e.currentTarget,
                              });
                            }
                          }}
                        >
                          <span className="switch-thumb" />
                        </button>

                        <button
                          type="button"
                          className="btn btn--sm"
                          data-testid={`schedule-edit-${rule.id}`}
                          aria-expanded={isEditing}
                          aria-label={`${isEditing ? "Thu gọn" : "Sửa"} lịch ${rule.time} cho ${slotDisplay}`}
                          disabled={saving || storageUnavailable}
                          onClick={() =>
                            setEditingRuleId((prev) =>
                              prev === rule.id ? null : rule.id,
                            )
                          }
                        >
                          {isEditing ? "Thu gọn" : "Sửa"}
                        </button>

                        <button
                          type="button"
                          className="icon-btn"
                          data-testid={`schedule-remove-${rule.id}`}
                          aria-label={`Xóa lịch ${rule.time} cho ${slotDisplay}`}
                          disabled={saving || storageUnavailable}
                          onClick={(e) =>
                            setConfirmAction({
                              kind: "remove",
                              rule,
                              triggerEl: e.currentTarget,
                            })
                          }
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>

                    {isEditing ? (
                      <div className="schedule-rule-editor">
                        <div className="schedule-rule-top">
                          <label className="schedule-field">
                            <span className="field-label">Slot Codex</span>
                            <select
                              className="select-input"
                              data-testid={`schedule-slot-${rule.id}`}
                              aria-label={`Chọn slot cho lịch ${rule.time}`}
                              value={rule.accountId}
                              disabled={saving || storageUnavailable}
                              onChange={(e) => {
                                const nextId = e.target.value;
                                markDirty((prev) =>
                                  prev.map((item) =>
                                    item.id === rule.id
                                      ? { ...item, accountId: nextId }
                                      : item,
                                  ),
                                );
                              }}
                            >
                              {slotMissing ? (
                                <option value={rule.accountId}>
                                  Slot đã xóa ({rule.accountId})
                                </option>
                              ) : null}
                              {accounts.map((acc) => (
                                <option key={acc.id} value={acc.id}>
                                  {acc.name}
                                </option>
                              ))}
                            </select>
                          </label>

                          <label className="schedule-field schedule-field--time">
                            <span className="field-label">Giờ (24h)</span>
                            <input
                              type="text"
                              inputMode="numeric"
                              placeholder="09:00"
                              className="text-input mono tabular"
                              data-testid={`schedule-time-${rule.id}`}
                              aria-label={`Giờ hẹn 24h cho lịch ${rule.id}`}
                              value={rule.time}
                              disabled={saving || storageUnavailable}
                              onChange={(e) => {
                                const nextTime = e.target.value;
                                markDirty((prev) =>
                                  prev.map((item) =>
                                    item.id === rule.id
                                      ? { ...item, time: nextTime }
                                      : item,
                                  ),
                                );
                              }}
                            />
                          </label>
                        </div>

                        <div
                          className="schedule-days-row"
                          data-testid={`schedule-days-${rule.id}`}
                          role="group"
                          aria-label={`Chọn ngày trong tuần (${formatDaysLabel(rule.days)})`}
                        >
                          {ISO_DAYS.map((day) => {
                            const selected = rule.days.includes(day);
                            return (
                              <button
                                key={day}
                                type="button"
                                className={`day-chip ${selected ? "day-chip--active" : ""}`}
                                aria-pressed={selected}
                                aria-label={`Chọn thứ ${DAY_SHORT_LABELS[day]} cho lịch ${rule.time}`}
                                disabled={saving || storageUnavailable}
                                onClick={() => handleToggleDay(rule.id, day)}
                              >
                                {DAY_SHORT_LABELS[day]}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}

          {formError ? (
            <div className="inline-alert" role="alert" data-testid="schedule-error">
              <AlertCircle size={14} />
              <span>{formError}</span>
            </div>
          ) : null}
        </div>
      </Modal>

      {confirmAction?.kind === "enable" ? (
        <Modal
          title="Xác nhận bật lịch đánh thức"
          subtitle={`${slotNameById.get(confirmAction.rule.accountId) ?? "Slot"} · ${confirmAction.rule.time}`}
          testId="schedule-enable-confirm-modal"
          returnFocusElement={confirmAction.triggerEl}
          onClose={() => setConfirmAction(null)}
          footer={
            <>
              <button
                type="button"
                className="btn"
                data-testid="schedule-enable-cancel-btn"
                onClick={() => setConfirmAction(null)}
              >
                Hủy
              </button>
              <button
                type="button"
                className="btn btn--primary"
                data-testid="schedule-enable-confirm-btn"
                onClick={() => {
                  applyEnableRule(confirmAction.rule.id, true);
                  setConfirmAction(null);
                }}
              >
                Xác nhận bật
              </button>
            </>
          }
        >
          <p>
            Khi đến giờ hẹn, hệ thống sẽ tự động gửi tối đa 1 lượt đánh thức nếu slot đủ điều kiện.
            Thao tác này mở cửa sổ 5 giờ mới và <strong>có thể tiêu tốn quota</strong>. Nhấn
            &quot;Lưu lịch&quot; sau khi xác nhận để áp dụng.
          </p>
        </Modal>
      ) : null}

      {confirmAction?.kind === "remove" ? (
        <Modal
          title="Xác nhận xóa lịch đánh thức"
          subtitle={`${slotNameById.get(confirmAction.rule.accountId) ?? "Slot"} · ${confirmAction.rule.time}`}
          testId="schedule-remove-confirm-modal"
          returnFocusElement={addRuleBtnRef.current ?? confirmAction.triggerEl}
          onClose={() => setConfirmAction(null)}
          footer={
            <>
              <button
                type="button"
                className="btn"
                data-testid="schedule-remove-cancel-btn"
                onClick={() => setConfirmAction(null)}
              >
                Hủy
              </button>
              <button
                type="button"
                className="btn btn--danger"
                data-testid="schedule-remove-confirm-btn"
                onClick={() => {
                  applyRemoveRule(confirmAction.rule.id);
                  setConfirmAction(null);
                }}
              >
                Xóa khỏi nháp
              </button>
            </>
          }
        >
          <p>
            Lịch sẽ bị xóa khỏi danh sách sau khi bạn nhấn &quot;Lưu lịch&quot;. Các lượt đã chạy
            trước đây vẫn được giữ trong nhật ký.
          </p>
        </Modal>
      ) : null}
    </>
  );
}
