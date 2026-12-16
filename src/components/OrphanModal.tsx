import { AlertCircle, Trash2 } from "lucide-react";
import type { OrphanAccountDir, OrphanSummary, ToolId } from "../types";
import { MESSAGES } from "../utils/messages";
import { Modal } from "./Modal";

interface OrphanModalProps {
  items: OrphanAccountDir[];
  summary: OrphanSummary;
  deletingKeys: ReadonlySet<string>;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onDeleteOrphan: (toolId: ToolId, id: string) => Promise<void>;
  onClose: () => void;
}

export function OrphanModal({
  items,
  summary,
  deletingKeys,
  serverError,
  returnFocusElement,
  onDeleteOrphan,
  onClose,
}: OrphanModalProps) {
  const hasDeleting = deletingKeys.size > 0;

  return (
    <Modal
      title="Orphan profile cleanup"
      subtitle={`${summary.count} unreferenced directory(s) · ${summary.totalSizeLabel}`}
      testId="settings-orphan-modal"
      closeDisabled={hasDeleting}
      closeOnBackdrop={!hasDeleting}
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <button
          type="button"
          className="btn btn--primary"
          data-testid="settings-orphan-close-btn"
          disabled={hasDeleting}
          onClick={onClose}
        >
          Close
        </button>
      }
    >
      {serverError ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{serverError}</span>
        </div>
      ) : null}

      {items.length === 0 ? (
        <p className="settings-row-desc">
          No orphan profile directories found on disk.
        </p>
      ) : (
        <div className="orphan-list">
          {items.map((item) => {
            const key = `${item.toolId}-${item.id}`;
            const isDeleting = deletingKeys.has(key);
            return (
              <div key={key} className="orphan-item">
                <div className="orphan-item-top">
                  <div className="orphan-item-meta">
                    <div className="orphan-item-title">
                      {item.toolId} · <span className="mono">{item.id}</span> ·{" "}
                      <span className="mono tabular">{item.sizeLabel}</span>
                    </div>
                    <div className="orphan-item-path mono">{item.path}</div>
                  </div>
                  <button
                    type="button"
                    className="btn btn--danger btn--sm"
                    data-testid={`settings-orphan-delete-${item.toolId}-${item.id}-btn`}
                    disabled={item.inUse || isDeleting}
                    onClick={() => void onDeleteOrphan(item.toolId, item.id)}
                  >
                    <Trash2 size={13} />
                    <span>{isDeleting ? "Deleting..." : "Delete"}</span>
                  </button>
                </div>
                {item.inUse ? (
                  <div className="inline-alert inline-alert--amber" role="alert">
                    <AlertCircle size={13} />
                    <span>{MESSAGES.MSG16}</span>
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}
    </Modal>
  );
}
