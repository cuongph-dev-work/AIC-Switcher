import { useEffect, useRef, useState } from "react";
import { AlertCircle, CheckCircle2, HelpCircle, Play, SkipForward } from "lucide-react";
import { AskAiBox } from "../components/AskAiBox";
import { Modal } from "../components/Modal";
import { api, extractErrorPayload } from "../tauri";
import type {
  AssistanceKind,
  AssistancePreview,
  CodexAccount,
  DiagnosticReport,
  DiagnosticStatus,
} from "../types";
import {
  formatAssistanceKindLabel,
  formatDiagnosticCodeGuidance,
  formatDiagnosticKeyLabel,
  formatDiagnosticStatusLabel,
  formatLocalDateTime,
  mapOpsErrorToMessage,
} from "../utils/opsFormat";

interface DiagnosticsScreenProps {
  accounts: readonly CodexAccount[];
  platformOs?: "windows" | "macos";
  initialAccountId?: string | null;
  initialReport?: DiagnosticReport | null;
  initialAssistancePreview?: AssistancePreview | null;
  returnFocusElement?: HTMLElement | null;
  opsUnauthorized?: boolean;
  onUnauthorized?: () => void;
  onClose: () => void;
}

const ASSISTANCE_KINDS: readonly AssistanceKind[] = [
  "troubleshoot",
  "report",
  "install",
  "import",
  "provider",
  "synara",
];

function StatusBadge({ status }: { status: DiagnosticStatus }) {
  switch (status) {
    case "pass":
      return (
        <span className="status-pill status-pill--ok">
          <CheckCircle2 size={12} />
          <span>{formatDiagnosticStatusLabel(status)}</span>
        </span>
      );
    case "fail":
      return (
        <span className="status-pill status-pill--err">
          <AlertCircle size={12} />
          <span>{formatDiagnosticStatusLabel(status)}</span>
        </span>
      );
    case "skipped":
      return (
        <span className="status-pill">
          <SkipForward size={12} />
          <span>{formatDiagnosticStatusLabel(status)}</span>
        </span>
      );
    case "manual":
      return (
        <span className="status-pill status-pill--info">
          <HelpCircle size={12} />
          <span>{formatDiagnosticStatusLabel(status)}</span>
        </span>
      );
  }
}

export interface ExecuteDiagnosticsRunDeps {
  accountId: string | null;
  runningRef: { current: boolean };
  unauthorizedRef: { current: boolean };
  mountedRef: { current: boolean };
  runDiagnostics: (query: { accountId: string | null }) => Promise<DiagnosticReport>;
  setRunning: (running: boolean) => void;
  setErrorMessage: (message: string | null) => void;
  setReport: (report: DiagnosticReport | null) => void;
  setLocalUnauthorized: (unauthorized: boolean) => void;
  setSelectedAccountId: (accountId: string) => void;
  onUnauthorized?: () => void;
  onClose: () => void;
}

export async function executeDiagnosticsRun({
  accountId,
  runningRef,
  unauthorizedRef,
  mountedRef,
  runDiagnostics,
  setRunning,
  setErrorMessage,
  setReport,
  setLocalUnauthorized,
  setSelectedAccountId,
  onUnauthorized,
  onClose,
}: ExecuteDiagnosticsRunDeps): Promise<void> {
  if (runningRef.current || unauthorizedRef.current) return;
  runningRef.current = true;
  setRunning(true);
  setErrorMessage(null);
  try {
    const next = await runDiagnostics({ accountId });
    if (!mountedRef.current || unauthorizedRef.current) return;
    setReport(next);
  } catch (err: unknown) {
    if (!mountedRef.current) return;
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      unauthorizedRef.current = true;
      setLocalUnauthorized(true);
      setReport(null);
      setErrorMessage(mapOpsErrorToMessage(payload));
      onUnauthorized?.();
      onClose();
      return;
    }
    if (unauthorizedRef.current) return;
    if (payload.code === "ERR_NOT_FOUND") {
      setErrorMessage(mapOpsErrorToMessage(payload));
      setSelectedAccountId("");
      return;
    }
    setErrorMessage(mapOpsErrorToMessage(payload));
  } finally {
    runningRef.current = false;
    if (mountedRef.current) {
      setRunning(false);
    }
  }
}

export function DiagnosticsScreen({
  accounts,
  platformOs = "windows",
  initialAccountId = null,
  initialReport = null,
  initialAssistancePreview = null,
  returnFocusElement,
  opsUnauthorized = false,
  onUnauthorized,
  onClose,
}: DiagnosticsScreenProps) {
  const [localUnauthorized, setLocalUnauthorized] = useState(false);
  const effectiveUnauthorized = opsUnauthorized || localUnauthorized;
  const [selectedAccountId, setSelectedAccountId] = useState<string>(
    initialAccountId ?? "",
  );
  const [report, setReport] = useState<DiagnosticReport | null>(() =>
    effectiveUnauthorized ? null : initialReport,
  );
  const [running, setRunning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(() =>
    effectiveUnauthorized
      ? mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        })
      : null,
  );
  const [assistKind, setAssistKind] = useState<AssistanceKind>("troubleshoot");
  const runningRef = useRef(false);
  const mountedRef = useRef(true);
  const unauthorizedRef = useRef(effectiveUnauthorized);
  unauthorizedRef.current = effectiveUnauthorized;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (effectiveUnauthorized) {
      runningRef.current = false;
      setRunning(false);
      setReport(null);
      setErrorMessage(
        mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        }),
      );
    }
  }, [effectiveUnauthorized]);

  useEffect(() => {
    if (selectedAccountId && !accounts.some((a) => a.id === selectedAccountId)) {
      setSelectedAccountId("");
    }
  }, [accounts, selectedAccountId]);

  const handleRunDiagnostics = async () => {
    await executeDiagnosticsRun({
      accountId: selectedAccountId || null,
      runningRef,
      unauthorizedRef,
      mountedRef,
      runDiagnostics: (query) => api.runDiagnostics(query),
      setRunning,
      setErrorMessage,
      setReport,
      setLocalUnauthorized,
      setSelectedAccountId,
      onUnauthorized,
      onClose,
    });
  };

  return (
    <Modal
      title="Chẩn đoán hệ thống & Ask AI"
      subtitle="Kiểm tra 5 bước CLI → Hồ sơ → Proxy → /v1/models → Client (không phát sinh request sinh nội dung)"
      testId="diagnostics-panel"
      variant="drawer"
      closeDisabled={running}
      closeOnBackdrop={!running}
      returnFocusElement={returnFocusElement}
      onClose={() => {
        if (!running) onClose();
      }}
      footer={
        <button
          type="button"
          className="btn"
          data-testid="diagnostics-close-btn"
          disabled={running}
          onClick={onClose}
        >
          Đóng
        </button>
      }
    >
      <div className="diagnostics-body">
        <div className="diagnostics-controls">
          <label className="schedule-field">
            <span className="field-label">Slot kiểm tra (tùy chọn)</span>
            <select
              className="select-input"
              data-testid="diagnostics-account-select"
              value={selectedAccountId}
              disabled={running || effectiveUnauthorized}
              onChange={(e) => setSelectedAccountId(e.target.value)}
            >
              <option value="">Slot đang phục vụ / mặc định</option>
              {accounts.map((acc) => (
                <option key={acc.id} value={acc.id}>
                  {acc.name}
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            className="btn btn--primary"
            data-testid="diagnostics-run"
            disabled={running || effectiveUnauthorized}
            onClick={() => void handleRunDiagnostics()}
          >
            <Play size={13} />
            <span>{running ? "Đang kiểm tra..." : "Chạy chẩn đoán"}</span>
          </button>
        </div>

        {errorMessage ? (
          <div className="inline-alert" role="alert" data-testid="diagnostics-error">
            <AlertCircle size={14} />
            <span>{errorMessage}</span>
          </div>
        ) : null}

        {report && !effectiveUnauthorized ? (
          <div className="diagnostics-steps" data-testid="diagnostics-steps-list">
            <div className="muted-text tabular">
              Kiểm tra lúc: {formatLocalDateTime(report.checkedAt)}
            </div>
            {report.steps.map((step) => (
              <div
                key={step.key}
                className="diagnostics-step-row"
                data-testid={`diagnostics-step-${step.key}`}
              >
                <div className="diagnostics-step-top">
                  <strong>{formatDiagnosticKeyLabel(step.key)}</strong>
                  <div className="diagnostics-step-badges">
                    <StatusBadge status={step.status} />
                    {step.code ? (
                      <span className="plan-pill mono">{step.code}</span>
                    ) : null}
                    <span className="muted-text tabular">
                      {formatLocalDateTime(step.at)}
                    </span>
                  </div>
                </div>
                <p className="diagnostics-step-desc">
                  {formatDiagnosticCodeGuidance(step.key, step.status, step.code, platformOs)}
                </p>
              </div>
            ))}
          </div>
        ) : (
          <div className="ops-empty-card" data-testid="diagnostics-empty">
            Nhấn &quot;Chạy chẩn đoán&quot; để kiểm tra tình trạng CLI, hồ sơ, Local Proxy và danh
            sách model. Bước 5 (Client) luôn cần bạn đối chiếu trực tiếp trong Synara/IDE.
          </div>
        )}

        <section className="diagnostics-ask-section" aria-label="Hộp Ask AI dùng chung">
          <div className="diagnostics-ask-controls">
            <label className="schedule-field">
              <span className="field-label">Mẫu hướng dẫn / báo cáo (allowlist)</span>
              <select
                className="select-input"
                data-testid="diagnostics-ask-kind"
                value={assistKind}
                disabled={running || effectiveUnauthorized}
                onChange={(e) => setAssistKind(e.target.value as AssistanceKind)}
              >
                {ASSISTANCE_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {formatAssistanceKindLabel(k)}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <AskAiBox
            kind={assistKind}
            accountId={selectedAccountId || null}
            initialPreview={initialAssistancePreview}
            opsUnauthorized={effectiveUnauthorized}
            onUnauthorized={onUnauthorized}
          />
        </section>
      </div>
    </Modal>
  );
}
