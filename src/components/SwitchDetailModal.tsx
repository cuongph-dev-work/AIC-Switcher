import { useEffect, useMemo, useRef, useState } from "react";
import { AlertCircle } from "lucide-react";
import { Modal } from "./Modal";
import { api, extractErrorPayload } from "../tauri";
import type { CodexAccount, SwitchDetail, SwitchSample } from "../types";
import {
  formatDataAge,
  formatDeltaPp,
  formatDurationMs,
  formatLocalDateTime,
  formatMissingSampleReason,
  formatOpsCounter,
  formatOpsPercent,
  formatSignedOpsCounter,
  formatSlotLabel,
  formatSwitchKindLabel,
  formatSwitchReasonLabel,
  mapOpsErrorToMessage,
} from "../utils/opsFormat";

interface SwitchDetailModalProps {
  switchId: string;
  accounts: readonly CodexAccount[];
  initialDetail?: SwitchDetail | null;
  returnFocusElement?: HTMLElement | null;
  onNotFound?: () => void;
  onUnauthorized?: () => void;
  onClose: () => void;
}

function SampleColumn({
  title,
  sample,
  slotNamesById,
}: {
  title: string;
  sample: SwitchSample | null;
  slotNamesById: ReadonlyMap<string, string>;
}) {
  if (!sample) {
    return (
      <div className="switch-sample-col card" data-testid={`switch-sample-${title === "Trước" ? "before" : "after"}-empty`}>
        <h3 className="switch-sample-title">{title}</h3>
        <p className="muted-text">Chưa có mẫu so sánh.</p>
      </div>
    );
  }

  const quotaAge = formatDataAge(sample.observedAt, Date.parse(sample.at));

  return (
    <div className="switch-sample-col card" data-testid={`switch-sample-${title === "Trước" ? "before" : "after"}`}>
      <h3 className="switch-sample-title">{title}</h3>
      <dl className="switch-sample-dl tabular">
        <div>
          <dt>Thời điểm</dt>
          <dd>{formatLocalDateTime(sample.at)}</dd>
        </div>
        <div>
          <dt>Slot</dt>
          <dd>{formatSlotLabel(sample.accountId, slotNamesById)}</dd>
        </div>
        <div>
          <dt>Quota 5h / Tuần</dt>
          <dd>
            {formatOpsPercent(sample.fiveHour?.remainingPct)} /{" "}
            {formatOpsPercent(sample.weekly?.remainingPct)}
          </dd>
        </div>
        <div>
          <dt>Tuổi mẫu quota</dt>
          <dd>
            {sample.observedAt
              ? `${formatLocalDateTime(sample.observedAt)} (${quotaAge.label})`
              : "Chưa có mẫu"}
          </dd>
        </div>
        <div>
          <dt>Input</dt>
          <dd className="mono">{formatOpsCounter(sample.input)}</dd>
        </div>
        <div>
          <dt>Cached</dt>
          <dd className="mono">{formatOpsCounter(sample.cached)}</dd>
        </div>
        <div>
          <dt>Uncached</dt>
          <dd className="mono">{formatOpsCounter(sample.uncached)}</dd>
        </div>
        <div>
          <dt>Cache hit</dt>
          <dd className="mono">{formatOpsPercent(sample.hitPct)}</dd>
        </div>
        <div>
          <dt>TTFT / Thời lượng</dt>
          <dd className="mono">
            {formatDurationMs(sample.ttftMs)} / {formatDurationMs(sample.durationMs)}
          </dd>
        </div>
      </dl>
    </div>
  );
}

export function SwitchDetailModal({
  switchId,
  accounts,
  initialDetail = null,
  returnFocusElement,
  onNotFound,
  onUnauthorized,
  onClose,
}: SwitchDetailModalProps) {
  const [detail, setDetail] = useState<SwitchDetail | null>(initialDetail);
  const [loading, setLoading] = useState(initialDetail === null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const onNotFoundRef = useRef(onNotFound);
  onNotFoundRef.current = onNotFound;
  const onUnauthorizedRef = useRef(onUnauthorized);
  onUnauthorizedRef.current = onUnauthorized;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const slotNamesById = useMemo(
    () => new Map(accounts.map((a) => [a.id, a.name])),
    [accounts],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (initialDetail !== null && initialDetail.event.id === switchId) {
      setDetail(initialDetail);
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setErrorMessage(null);

    api
      .getSwitchDetail({ switchId })
      .then((res) => {
        if (cancelled || !mountedRef.current) return;
        setDetail(res);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled || !mountedRef.current) return;
        const payload = extractErrorPayload(err);
        setLoading(false);
        if (payload.code === "ERR_UNAUTHORIZED") {
          onUnauthorizedRef.current?.();
          onCloseRef.current();
          return;
        }
        if (payload.code === "ERR_NOT_FOUND") {
          setErrorMessage(mapOpsErrorToMessage(payload));
          onNotFoundRef.current?.();
          onCloseRef.current();
          return;
        }
        setErrorMessage(mapOpsErrorToMessage(payload));
      });

    return () => {
      cancelled = true;
    };
  }, [initialDetail, switchId]);

  return (
    <Modal
      title="Chi tiết chuyển slot"
      subtitle={
        detail
          ? `${formatLocalDateTime(detail.event.at)} · ${formatSwitchKindLabel(detail.event.kind)}`
          : "Đang tải..."
      }
      testId="switch-detail-modal"
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <button
          type="button"
          className="btn btn--primary"
          data-testid="switch-detail-close-btn"
          onClick={onClose}
        >
          Đóng
        </button>
      }
    >
      {loading ? (
        <div className="muted-text" aria-busy="true">
          Đang đọc dữ liệu trước/sau...
        </div>
      ) : null}

      {errorMessage ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {detail ? (
        <div className="switch-detail-body">
          <div className="ops-note-box">
            <div>
              <strong>Lộ trình:</strong> {formatSlotLabel(detail.event.fromSlot, slotNamesById)} →{" "}
              {formatSlotLabel(detail.event.toSlot, slotNamesById)}
            </div>
            <div>
              <strong>Lý do:</strong> {formatSwitchReasonLabel(detail.event.reason)} ·{" "}
              <strong>Model:</strong> <span className="mono">{detail.event.model ?? "—"}</span>
            </div>
          </div>

          <section className="switch-delta-box" aria-label="Chênh lệch quan sát được">
            <div className="switch-delta-header">
              <strong>Chênh lệch quan sát được</strong>
              <span className="muted-text">
                Chỉ đối chiếu số liệu cùng phiên và cùng model (không suy diễn nguyên nhân)
              </span>
            </div>
            <div className="switch-delta-metrics tabular">
              <div>
                <span className="ops-stat-label">Biến động Uncached</span>
                <strong className="mono" data-testid="switch-delta-uncached">
                  {formatSignedOpsCounter(detail.deltaUncached)}
                </strong>
              </div>
              <div>
                <span className="ops-stat-label">Biến động Cache hit</span>
                <strong className="mono" data-testid="switch-delta-hit-pp">
                  {formatDeltaPp(detail.deltaHitPp)}
                </strong>
              </div>
            </div>
          </section>

          {detail.reason ? (
            <div className="inline-alert inline-alert--warning" role="status" data-testid="switch-detail-reason">
              <AlertCircle size={14} />
              <span>{formatMissingSampleReason(detail.reason)}</span>
            </div>
          ) : null}

          <div className="switch-columns-grid">
            <SampleColumn title="Trước" sample={detail.before} slotNamesById={slotNamesById} />
            <SampleColumn title="Sau" sample={detail.after} slotNamesById={slotNamesById} />
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
