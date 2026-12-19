import { useState, type FormEvent } from "react";
import { AlertCircle, Loader2 } from "lucide-react";
import type { CodexAccount } from "../types";
import { getDefaultUpstreamError, redactSensitiveUiText } from "../utils/messages";
import { validateAccountName, validateWeeklyThreshold } from "../utils/validation";
import { AskAiBox } from "./AskAiBox";
import { Modal } from "./Modal";

export type CodexAddMode = "import_default" | "new_profile";

interface AddCodexModalProps {
  initialMode: CodexAddMode;
  initialName: string;
  hasDefaultAccount: boolean;
  platformOs?: "windows" | "macos";
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  opsUnauthorized?: boolean;
  onOpsUnauthorized?: () => void;
  onSubmit: (mode: CodexAddMode, name: string) => Promise<void>;
  onClose: () => void;
}

export function AddCodexModal({
  initialMode,
  initialName,
  hasDefaultAccount,
  platformOs = "windows",
  submitting,
  serverError,
  returnFocusElement,
  opsUnauthorized = false,
  onOpsUnauthorized,
  onSubmit,
  onClose,
}: AddCodexModalProps) {
  const [mode, setMode] = useState<CodexAddMode>(
    initialMode === "import_default" && hasDefaultAccount
      ? "new_profile"
      : initialMode,
  );
  const [name, setName] = useState(initialName);
  const [fieldError, setFieldError] = useState<string | null>(null);

  const handleModeChange = (nextMode: CodexAddMode) => {
    setMode(nextMode);
    setFieldError(null);
    if (nextMode === "import_default" && (!name.trim() || name === "Codex Account 1")) {
      setName("Machine Default");
    } else if (nextMode === "new_profile" && (!name.trim() || name === "Machine Default")) {
      setName("Codex Account 1");
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const check = validateAccountName(name);
    if (!check.ok) {
      setFieldError(check.message);
      return;
    }
    setFieldError(null);
    await onSubmit(mode, check.value);
  };

  const activeError = fieldError ?? serverError;

  return (
    <Modal
      title="Add Codex account"
      subtitle="Import your default ~/.codex session or sign in to an isolated profile."
      testId="codex-add-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      initialFocusSelector='[data-testid="codex-add-name-input"]'
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="codex-add-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            form="codex-add-form"
            className="btn btn--primary"
            data-testid="codex-add-submit-btn"
            disabled={submitting || (mode === "import_default" && hasDefaultAccount)}
          >
            {submitting ? "Working..." : mode === "import_default" ? "Import ~/.codex" : "Start OAuth login"}
          </button>
        </>
      }
    >
      <form id="codex-add-form" onSubmit={handleSubmit} noValidate className="field-group">
        <div className="mode-selector">
          <button
            type="button"
            className={`mode-option ${mode === "import_default" ? "mode-option--active" : ""}`}
            data-testid="codex-add-mode-import"
            disabled={hasDefaultAccount || submitting}
            onClick={() => handleModeChange("import_default")}
          >
            <span className="mode-option-title">Import ~/.codex</span>
            <span className="mode-option-desc">
              {hasDefaultAccount
                ? "Already imported"
                : "Read existing user auth.json"}
            </span>
          </button>

          <button
            type="button"
            className={`mode-option ${mode === "new_profile" ? "mode-option--active" : ""}`}
            data-testid="codex-add-mode-oauth"
            disabled={submitting}
            onClick={() => handleModeChange("new_profile")}
          >
            <span className="mode-option-title">New isolated OAuth</span>
            <span className="mode-option-desc">
              {platformOs === "macos"
                ? "Separate CODEX_HOME + symlinks"
                : "Separate CODEX_HOME + junctions"}
            </span>
          </button>
        </div>

        <label className="field-group">
          <span className="field-label">Account name</span>
          <input
            type="text"
            className="text-input"
            data-testid="codex-add-name-input"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (fieldError) setFieldError(null);
            }}
            placeholder={mode === "import_default" ? "Machine Default" : "Codex Account 1"}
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
      <AskAiBox
        kind="import"
        compact
        opsUnauthorized={opsUnauthorized}
        onUnauthorized={onOpsUnauthorized}
      />
    </Modal>
  );
}

export interface CodexLoginWatchState {
  status: "pending" | "error";
  pendingId: string;
  mode: "new_profile" | "relogin";
  name?: string;
  accountId?: string;
  errorMessage?: string;
  returnFocusElement?: HTMLElement | null;
}

interface CodexLoginWatchModalProps {
  watchState: CodexLoginWatchState;
  busy: boolean;
  returnFocusElement?: HTMLElement | null;
  opsUnauthorized?: boolean;
  onOpsUnauthorized?: () => void;
  onCancelPending: () => Promise<void>;
  onRetry: () => Promise<void>;
  onCloseError: () => void;
}

export function CodexLoginWatchModal({
  watchState,
  busy,
  returnFocusElement,
  opsUnauthorized = false,
  onOpsUnauthorized,
  onCancelPending,
  onRetry,
  onCloseError,
}: CodexLoginWatchModalProps) {
  const isPending = watchState.status === "pending";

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
      title={watchState.mode === "relogin" ? "Re-authenticate Codex" : "Sign in to Codex"}
      subtitle="Complete the browser sign-in flow spawned by codex login."
      testId="codex-login-watch-modal"
      closeDisabled={busy}
      closeOnBackdrop={!busy}
      returnFocusElement={returnFocusElement ?? watchState.returnFocusElement}
      onClose={handleEscapeOrClose}
      footer={
        isPending ? (
          <button
            type="button"
            className="btn"
            data-testid="codex-login-cancel-btn"
            disabled={busy}
            onClick={() => void onCancelPending()}
          >
            Cancel login
          </button>
        ) : (
          <>
            <button
              type="button"
              className="btn"
              data-testid="codex-login-close-btn"
              disabled={busy}
              onClick={onCloseError}
            >
              Close
            </button>
            <button
              type="button"
              className="btn btn--primary"
              data-testid="codex-login-retry-btn"
              disabled={busy}
              onClick={() => void onRetry()}
            >
              Retry
            </button>
          </>
        )
      }
    >
      {isPending ? (
        <div className="pending-box">
          <Loader2 size={16} className="spin" />
          <span>Waiting for Codex OAuth confirmation (up to 180s)...</span>
        </div>
      ) : (
        <div className="field-group">
          <div className="inline-alert" role="alert">
            <AlertCircle size={15} />
            <span>
              {watchState.errorMessage
                ? redactSensitiveUiText(watchState.errorMessage).trim() ||
                  getDefaultUpstreamError()
                : getDefaultUpstreamError()}
            </span>
          </div>
          <AskAiBox
            kind="troubleshoot"
            accountId={watchState.accountId ?? null}
            compact
            opsUnauthorized={opsUnauthorized}
            onUnauthorized={onOpsUnauthorized}
          />
        </div>
      )}
    </Modal>
  );
}

interface WeeklyLockModalProps {
  account: CodexAccount;
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onSave: (enabled: boolean, remainingThreshold: number) => Promise<void>;
  onClose: () => void;
}

export function WeeklyLockModal({
  account,
  submitting,
  serverError,
  returnFocusElement,
  onSave,
  onClose,
}: WeeklyLockModalProps) {
  const [enabled, setEnabled] = useState(account.weeklyLock?.enabled ?? false);
  const [thresholdText, setThresholdText] = useState(
    String(account.weeklyLock?.remainingThreshold ?? 20),
  );
  const [fieldError, setFieldError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const check = validateWeeklyThreshold(thresholdText);
    if (!check.ok) {
      setFieldError(check.message);
      return;
    }
    setFieldError(null);
    await onSave(enabled, check.value);
  };

  const activeError = fieldError ?? serverError;

  return (
    <Modal
      title="Weekly quota lock"
      subtitle={`Reserve weekly capacity on ${account.name}.`}
      testId="codex-weekly-lock-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      initialFocusSelector='[data-testid="codex-weekly-lock-threshold-input"]'
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="codex-weekly-lock-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            form="codex-weekly-lock-form"
            className="btn btn--primary"
            data-testid="codex-weekly-lock-save-btn"
            disabled={submitting}
          >
            Save
          </button>
        </>
      }
    >
      <form id="codex-weekly-lock-form" onSubmit={handleSubmit} noValidate className="field-group">
        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">Enable Weekly Lock</span>
            <span className="settings-row-desc">
              Automatically exclude this slot from routing when weekly quota hits threshold.
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label="Enable Weekly Lock"
            data-testid="codex-weekly-lock-toggle"
            className={`switch ${enabled ? "switch--on" : ""}`}
            onClick={() => setEnabled((prev) => !prev)}
            disabled={submitting}
          >
            <span className="switch-thumb" />
          </button>
        </div>

        <label className="field-group">
          <span className="field-label">Lock when weekly remaining % ≤ (1–99)</span>
          <input
            type="number"
            min={1}
            max={99}
            step={1}
            className="text-input mono tabular"
            data-testid="codex-weekly-lock-threshold-input"
            value={thresholdText}
            onChange={(e) => {
              setThresholdText(e.target.value);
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

interface CodexRenameModalProps {
  account: CodexAccount;
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onSave: (name: string) => Promise<void>;
  onClose: () => void;
}

export function CodexRenameModal({
  account,
  submitting,
  serverError,
  returnFocusElement,
  onSave,
  onClose,
}: CodexRenameModalProps) {
  const [name, setName] = useState(account.name);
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
      title="Rename Codex account"
      testId="codex-rename-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      initialFocusSelector='[data-testid="codex-rename-input"]'
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="codex-rename-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            form="codex-rename-form"
            className="btn btn--primary"
            data-testid="codex-rename-save-btn"
            disabled={submitting}
          >
            Save
          </button>
        </>
      }
    >
      <form id="codex-rename-form" onSubmit={handleSubmit} noValidate className="field-group">
        <label className="field-group">
          <span className="field-label">Display name</span>
          <input
            type="text"
            className="text-input"
            data-testid="codex-rename-input"
            value={name}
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

interface CodexDeleteModalProps {
  account: CodexAccount;
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onConfirm: (deleteProfileData: boolean) => Promise<void>;
  onClose: () => void;
}

export function CodexDeleteModal({
  account,
  submitting,
  serverError,
  returnFocusElement,
  onConfirm,
  onClose,
}: CodexDeleteModalProps) {
  const [deleteFiles, setDeleteFiles] = useState(!account.isDefault);

  return (
    <Modal
      title="Delete Codex account"
      subtitle={account.name}
      testId="codex-delete-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="codex-delete-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className="btn btn--danger"
            data-testid="codex-delete-confirm-btn"
            disabled={submitting}
            onClick={() => void onConfirm(account.isDefault ? false : deleteFiles)}
          >
            Delete
          </button>
        </>
      }
    >
      <p>
        {account.isDefault
          ? "Remove Machine Default from AI Switcher? Your original ~/.codex folder will never be deleted."
          : "Remove this Codex slot from the Fill-First queue?"}
      </p>

      {!account.isDefault ? (
        <label className="checkbox-row">
          <input
            type="checkbox"
            data-testid="codex-delete-files-checkbox"
            checked={deleteFiles}
            onChange={(e) => setDeleteFiles(e.target.checked)}
            disabled={submitting}
          />
          <span>
            Also delete isolated profile directory (safe link / directory removal)
          </span>
        </label>
      ) : null}

      {serverError ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{serverError}</span>
        </div>
      ) : null}
    </Modal>
  );
}

interface RotateKeyModalProps {
  platformOs?: "windows" | "macos";
  submitting: boolean;
  serverError: string | null;
  returnFocusElement?: HTMLElement | null;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

export function RotateKeyModal({
  platformOs = "windows",
  submitting,
  serverError,
  returnFocusElement,
  onConfirm,
  onClose,
}: RotateKeyModalProps) {
  return (
    <Modal
      title="Rotate Proxy API key"
      testId="codex-rotate-key-modal"
      closeDisabled={submitting}
      closeOnBackdrop={!submitting}
      returnFocusElement={returnFocusElement}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn"
            data-testid="codex-rotate-key-cancel-btn"
            onClick={onClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="button"
            className="btn btn--danger"
            data-testid="codex-rotate-key-confirm-btn"
            disabled={submitting}
            onClick={() => void onConfirm()}
          >
            Rotate key
          </button>
        </>
      }
    >
      <p>
        {platformOs === "macos"
          ? "Generate a new proxy API key stored in Apple Keychain. The previous key stops working immediately for Synara Codex clients."
          : "Generate a new DPAPI-encrypted proxy API key. The previous key stops working immediately for Synara Codex clients."}
      </p>
      <p className="modal-note">
        Lưu ý: Xoay khóa chính chỉ thay thế Primary Key và giữ nguyên hoạt động của các API key phụ.
      </p>
      {serverError ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{serverError}</span>
        </div>
      ) : null}
    </Modal>
  );
}
