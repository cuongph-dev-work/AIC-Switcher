import { useEffect, useRef, useState } from "react";
import { AlertCircle, CheckCircle2, Copy, Eye } from "lucide-react";
import { api, extractErrorPayload } from "../tauri";
import type { AssistanceKind, AssistancePreview } from "../types";
import { copyTextToClipboard } from "../utils/mainWindowPlugins";
import {
  formatAssistanceKindLabel,
  formatLocalDateTime,
  mapOpsErrorToMessage,
} from "../utils/opsFormat";

interface AskAiBoxProps {
  kind: AssistanceKind;
  accountId?: string | null;
  title?: string;
  compact?: boolean;
  initialPreview?: AssistancePreview | null;
  onUnauthorized?: () => void;
}

export async function copyPreviewWithFallback(
  text: string,
  copyFn: (value: string) => Promise<void> = copyTextToClipboard,
): Promise<{ copied: boolean; errorMessage: string | null }> {
  try {
    await copyFn(text);
    return { copied: true, errorMessage: null };
  } catch {
    return {
      copied: false,
      errorMessage:
        "Không thể ghi vào clipboard. Bản xem trước vẫn được giữ bên dưới để bạn bôi đen và sao chép thủ công.",
    };
  }
}

export function AskAiBox({
  kind,
  accountId = null,
  title,
  compact = false,
  initialPreview = null,
  onUnauthorized,
}: AskAiBoxProps) {
  const [preview, setPreview] = useState<AssistancePreview | null>(
    initialPreview,
  );
  const [loading, setLoading] = useState(false);
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">(
    "idle",
  );
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const previewSeqRef = useRef(0);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (initialPreview === null) {
      setPreview(null);
      setCopyStatus("idle");
      setErrorMessage(null);
    }
  }, [kind, accountId, initialPreview]);

  const handlePreview = async () => {
    if (loading) return;
    const seq = ++previewSeqRef.current;
    setLoading(true);
    setCopyStatus("idle");
    setErrorMessage(null);
    try {
      const next = await api.prepareAssistance({
        kind,
        accountId: accountId ?? null,
      });
      if (previewSeqRef.current !== seq) return;
      setPreview(next);
    } catch (err: unknown) {
      if (previewSeqRef.current !== seq) return;
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        setPreview(null);
        onUnauthorized?.();
      }
      setErrorMessage(mapOpsErrorToMessage(payload));
    } finally {
      if (previewSeqRef.current === seq) {
        setLoading(false);
      }
    }
  };

  const handleCopy = async () => {
    if (!preview) return;
    setErrorMessage(null);
    const res = await copyPreviewWithFallback(preview.text);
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
            disabled={loading}
            onClick={() => void handlePreview()}
          >
            <Eye size={12} />
            <span>{loading ? "Đang dựng..." : "Xem trước"}</span>
          </button>

          <button
            type="button"
            className="btn btn--sm btn--primary"
            data-testid="ask-copy"
            disabled={loading || !preview}
            onClick={() => void handleCopy()}
          >
            <Copy size={12} />
            <span>{copyStatus === "copied" ? "Đã chép" : "Sao chép"}</span>
          </button>
        </div>
      </div>

      {preview ? (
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
