import { useState, type FormEvent } from "react";
import { AlertCircle, Loader2 } from "lucide-react";
import type { AntigravityAccount } from "../types";
import {
  MESSAGES,
  getDefaultUpstreamError,
  redactSensitiveUiText,
} from "../utils/messages";
import { validateAccountName } from "../utils/validation";
import { Modal } from "./Modal";

export interface AgyLoginWatchState {
  status: "pending" | "error";
  pendingId: string;
  previousAccountId: string | null;
  errorMessage?: string;
  returnFocusElement?: HTMLElement | null;
}

interface AgyLoginWatchModalProps {
  watchState: AgyLoginWatchState;
  activeAntigravityAccountId: string | null;
  busy: boolean;
  returnFocusElement?: HTMLElement | null;
  onCancelPending: () => Promise<void>;
  onRestorePrevious: (previousAccountId: string) => Promise<void>;
  onCloseError: () => void;
}

export function AgyLoginWatchModal({
  watchState,
  activeAntigravityAccountId,
  busy,
  returnFocusElement,
  onCancelPending,
  onRestorePrevious,
  onCloseError,
}: AgyLoginWatchModalProps) {
  const isPending = watchState.status === "pending";
  const restoreTargetId = watchState.previousAccountId;
  const showRestore =
    !isPending &&
    restoreTargetId != null &&
    restoreTargetId !== activeAntigravityAccountId;

  const handleEscapeOrClose = () => {
    if (busy) return;
    if (isPending) {
      void onCancelPending();
    } else {
      onCloseError();
    }
  };

  return (
    <Modal
      title="Sign in to Antigravity"
      subtitle="Complete Google OAuth in the browser launched by agy login."
      testId="agy-login-watch-modal"
      closeDisabled={busy}
      closeOnBackdrop={!busy}
      returnFocusElement={returnFocusElement ?? watchState.returnFocusElement}
      onClose={handleEscapeOrClose}
      footer={
        isPending ? (
          <button
            type="button"
            className="btn"
            data-testid="agy-login-cancel-btn"
            disabled={busy}
            onClick={() => void onCancelPending()}
          >
            Cancel
          </button>
        ) : (
          <>
            {showRestore ? (
              <button
                type="button"
                className="btn btn--primary"
                data-testid="agy-login-restore-btn"
                disabled={busy}
                onClick={() => void onRestorePrevious(restoreTargetId)}
              >
                Restore previous session
              </button>
            ) : null}
            <button
              type="button"
              className="btn"
              data-testid="agy-login-close-btn"
              disabled={busy}
              onClick={onCloseError}
            >
              Close
            </button>
          </>
        )
      }
    >
      {isPending ? (
        <div className="pending-box">
          <Loader2 size={16} className="spin" />
          <span>Waiting for agy CLI authentication (up to 180s)...</span>
        </div>
      ) : (
        <div className="inline-alert" role="alert">
          <AlertCircle size={15} />
          <span>
            {watchState.errorMessage
              ? redactSensitiveUiText(watchState.errorMessage).trim() ||
                getDefaultUpstreamError()
              : getDefaultUpstreamError()}
          </span>
        </div>
      )}
    </Modal>
  );
}

interface AgyRenameModalProps {
  account: AntigravityAccount;
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onSave: (name: string) => Promise<void>;
  onClose: () => void;
}

export function AgyRenameModal({
  account,
  submitting,
  serverError,
  returnFocusElement,
  onSave,
  onClose,
}: AgyRenameModalProps) {
  const [name, setName] = useState(account.name || account.email);
  const [fieldError, setFieldError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const check = validateAccountName(name);
    if (!check.ok) {
      setFieldError(check.message);
      return;
    }
    setFieldError(null);
    await onSave(check.value);
  };

  const activeError = fieldError ?? serverError;

  return (
    <Modal
      title="Rename Antigravity account"
      subtitle={account.email}
      testId="agy-rename-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      initialFocusSelector='[data-testid="agy-rename-input"]'
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="agy-rename-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            form="agy-rename-form"
            className="btn btn--primary"
            data-testid="agy-rename-save-btn"
            disabled={submitting}
          >
            Save
          </button>
        </>
      }
    >
      <form id="agy-rename-form" onSubmit={handleSubmit} className="field-group">
        <label className="field-group">
          <span className="field-label">Display alias</span>
          <input
            type="text"
            className="text-input"
            data-testid="agy-rename-input"
            value={name}
            maxLength={64}
            onChange={(e) => {
              setName(e.target.value);
              if (fieldError) setFieldError(null);
            }}
            disabled={submitting}
          />
        </label>
        {activeError ? (
          <div className="inline-alert" role="alert">
            <AlertCircle size={14} />
            <span>{activeError}</span>
          </div>
        ) : null}
      </form>
    </Modal>
  );
}

interface AgyDeleteModalProps {
  account: AntigravityAccount;
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

export function AgyDeleteModal({
  account,
  submitting,
  serverError,
  returnFocusElement,
  onConfirm,
  onClose,
}: AgyDeleteModalProps) {
  return (
    <Modal
      title="Remove from Switcher"
      subtitle={account.email}
      testId="agy-delete-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="agy-delete-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className="btn btn--danger"
            data-testid="agy-delete-confirm-btn"
            disabled={submitting}
            onClick={() => void onConfirm()}
          >
            Remove
          </button>
        </>
      }
    >
      <p>{MESSAGES.MSG12}</p>
      {serverError ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{serverError}</span>
        </div>
      ) : null}
    </Modal>
  );
}
