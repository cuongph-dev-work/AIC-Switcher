import { useEffect, useRef, useState } from "react";
import { AlertCircle, CheckCircle2, Copy, Eye } from "lucide-react";
import { api } from "../tauri";
import type { AssistanceKind, AssistancePreview } from "../types";
import { copyPreviewWithFallback } from "../utils/mainWindowPlugins";
import { runAskAiPreview } from "../utils/opsControllers";
import { formatAssistanceKindLabel, formatLocalDateTime, mapOpsErrorToMessage } from "../utils/opsFormat";

interface AskAiBoxProps {
  kind: AssistanceKind;
  accountId?: string | null;
  title?: string;
  compact?: boolean;
  initialPreview?: AssistancePreview | null;
  opsUnauthorized?: boolean;
  onUnauthorized?: () => void;
}

export function AskAiBox({
  kind,
  accountId = null,
  title,
  compact = false,
  initialPreview = null,
  opsUnauthorized = false,
  onUnauthorized,
}: AskAiBoxProps) {
  const [preview, setPreview] = useState<AssistancePreview | null>(() =>
    opsUnauthorized ? null : initialPreview,
  );
  const [loading, setLoading] = useState(false);
  const [localUnauthorized, setLocalUnauthorized] = useState(opsUnauthorized);
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">(
    "idle",
  );
  const [errorMessage, setErrorMessage] = useState<string | null>(() =>
    opsUnauthorized
      ? mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        })
      : null,
  );
  const mountedRef = useRef(true);
  const loadingRef = useRef(false);
  const unauthorizedRef = useRef(opsUnauthorized);
  unauthorizedRef.current = opsUnauthorized || localUnauthorized;
  const previewSeqRef = useRef(0);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      previewSeqRef.current += 1;
      loadingRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (opsUnauthorized) {
      unauthorizedRef.current = true;
      setLocalUnauthorized(true);
      setPreview(null);
      setCopyStatus("idle");
      setLoading(false);
      setErrorMessage(
        mapOpsErrorToMessage({
          code: "ERR_UNAUTHORIZED",
          message: "Unauthorized window",
        }),
      );
      loadingRef.current = false;
      previewSeqRef.current += 1;
    }
  }, [opsUnauthorized]);

  useEffect(() => {
    previewSeqRef.current += 1;
    loadingRef.current = false;
    setLoading(false);
    setCopyStatus("idle");
    if (unauthorizedRef.current) {
      setPreview(null);
      return;
    }
    setErrorMessage(null);
    setPreview(initialPreview);
  }, [kind, accountId, initialPreview]);

  const handlePreview = async () => {
    if (loadingRef.current || unauthorizedRef.current) return;
    loadingRef.current = true;
    const seq = ++previewSeqRef.current;
    setLoading(true);
    setCopyStatus("idle");
    setErrorMessage(null);

    try {
      const result = await runAskAiPreview({
        kind,
        accountId: accountId ?? null,
        seq,
        getCurrentSeq: () => previewSeqRef.current,
        prepareAssistance: api.prepareAssistance,
      });
      if (!mountedRef.current || result.status === "stale") return;

      if (result.status === "ok") {
        if (unauthorizedRef.current) {
          setPreview(null);
          return;
        }
        setPreview(result.preview);
        return;
      }
      if (result.status === "unauthorized") {
        unauthorizedRef.current = true;
        setLocalUnauthorized(true);
        setPreview(null);
        onUnauthorized?.();
      }
      setErrorMessage(result.message);
    } finally {
      if (mountedRef.current && previewSeqRef.current === seq) {
        loadingRef.current = false;
        setLoading(false);
      }
    }
  };

  const handleCopy = async () => {
    if (!preview || unauthorizedRef.current || opsUnauthorized) return;
    const seqAtCopy = previewSeqRef.current;
    setErrorMessage(null);
    const res = await copyPreviewWithFallback(preview.text);
    if (!mountedRef.current || previewSeqRef.current !== seqAtCopy) return;
    if (res.copied) {
      setCopyStatus("copied");
      return;
    }
    setCopyStatus("failed");
    setErrorMessage(res.errorMessage);
    textareaRef.current?.focus();
    textareaRef.current?.select();
  };

  return (
    <div
      className={`ask-ai-box ${compact ? "ask-ai-box--compact" : ""}`}
      data-testid="ask-ai-box"
    >
      <div className="ask-ai-header">
        <div className="ask-ai-title-wrap">
          <span className="ask-ai-title">
            {title ?? `Ask AI · ${formatAssistanceKindLabel(kind)}`}
          </span>
          <span className="ask-ai-subtitle">
            Chỉ tạo mẫu xem trước và cho bạn tự sao chép; không tự chạy lệnh hay gửi AI.
          </span>
        </div>

        <div className="ask-ai-actions">
          <button
            type="button"
            className="btn btn--sm"
            data-testid="ask-preview"
            disabled={loading || opsUnauthorized || localUnauthorized}
            onClick={() => void handlePreview()}
          >
            <Eye size={12} />
            <span>{loading ? "Đang dựng..." : "Xem trước"}</span>
          </button>

          <button
            type="button"
            className="btn btn--sm btn--primary"
            data-testid="ask-copy"
            disabled={loading || !preview || opsUnauthorized || localUnauthorized}
            onClick={() => void handleCopy()}
          >
            <Copy size={12} />
            <span>{copyStatus === "copied" ? "Đã chép" : "Sao chép"}</span>
          </button>
        </div>
      </div>

      {preview && !opsUnauthorized && !localUnauthorized ? (
        <div className="ask-ai-preview-wrap">
          <div className="ask-ai-meta muted-text tabular">
            Tạo lúc: {formatLocalDateTime(preview.generatedAt)}
          </div>
          <textarea
            ref={textareaRef}
            readOnly
            className="ask-ai-textarea mono"
            data-testid="ask-preview-text"
            aria-label="Nội dung mẫu Ask AI để sao chép thủ công"
            rows={compact ? 5 : 8}
            value={preview.text}
            onFocus={(e) => e.currentTarget.select()}
          />
        </div>
      ) : null}

      {copyStatus === "copied" ? (
        <div className="ops-copy-ok" role="status">
          <CheckCircle2 size={13} />
          <span>Đã sao chép đúng nội dung bản xem trước vào clipboard.</span>
        </div>
      ) : null}

      {errorMessage ? (
        <div className="inline-alert" role="alert" data-testid="ask-ai-error">
          <AlertCircle size={14} />
          <span>{errorMessage}</span>
        </div>
      ) : null}
    </div>
  );
}
