import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { AlertCircle, Check, Copy, KeyRound, Pencil, Plus, RotateCw, Trash2, X } from "lucide-react";
import { api, extractErrorPayload } from "../tauri";
import type { AppSnapshot, ProxyApiKeyMeta, ProxyConfig } from "../types";
import { copyTextToClipboard } from "../utils/mainWindowPlugins";
import { formatMsg, mapErrorToMessage, MESSAGES } from "../utils/messages";
import {
  computeProxyKeyRowLocks,
  computeProxyKeysModalFlags,
  decideCreateProxyKeySubmit,
  decideDeleteErrorOutcome,
  decideProxyKeysEscape,
  decideRemovedInlineRowEffect,
  decideRenameErrorOutcome,
  executeSessionGuardedReveal,
  resolveCreateButtonLabel,
  resolveCreatedBannerDisplay,
  shouldHandleCreateInputEnter,
  type CreatedProxyKeyBanner,
  type ProxyKeysInlineMode,
  type ProxyKeysInlinePending,
  type ProxyKeysModalFlags,
} from "../utils/proxyKeysController";
import { formatRelativeTime } from "../utils/quota";
import { validateProxyKeyName } from "../utils/validation";
import type { AlertBannerKind } from "./AppShell";
import { Modal } from "./Modal";

export interface ProxyKeyCreateFormProps {
  createName: string;
  creating: boolean;
  modalFlags: Pick<ProxyKeysModalFlags, "isAtLimit" | "createDisabled">;
  onChangeName: (value: string) => void;
  onSubmitCreate: () => void;
}

export function ProxyKeyCreateForm({
  createName,
  creating,
  modalFlags,
  onChangeName,
  onSubmitCreate,
}: ProxyKeyCreateFormProps) {
  const createButtonLabel = resolveCreateButtonLabel({
    isAtLimit: modalFlags.isAtLimit,
    creating,
  });

  const handleInputKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (
      shouldHandleCreateInputEnter({
        key: e.key,
        isComposing: e.nativeEvent?.isComposing,
        createDisabled: modalFlags.createDisabled,
      })
    ) {
      e.preventDefault();
      onSubmitCreate();
    }
  };

  return (
    <form
      id="proxy-key-create-form"
      className="proxy-key-create-form"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        onSubmitCreate();
      }}
    >
      <input
        type="text"
        className="text-input proxy-key-name-input"
        data-testid="proxy-key-name-input"
        aria-label="New API key name"
        placeholder="Device / client name (e.g. MacBook LAN)"
        value={createName}
        onChange={(e) => onChangeName(e.target.value)}
        onKeyDown={handleInputKeyDown}
      />
      <button
        type="submit"
        className="btn btn--primary"
        data-testid="proxy-key-create-btn"
        disabled={modalFlags.createDisabled}
      >
        {modalFlags.isAtLimit ? null : <Plus size={13} />}
        <span>{createButtonLabel}</span>
      </button>
    </form>
  );
}

interface ProxyKeysModalProps {
  proxyConfig: ProxyConfig;
  platformOs?: "windows" | "macos";
  returnFocusElement?: HTMLElement | null;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onShowAlert: (message: string, kind: AlertBannerKind, persistent?: boolean) => void;
  onOpsUnauthorized?: () => void;
  onOpenRotatePrimary: () => void;
  onClose: () => void;
}

export function ProxyKeysModal({
  proxyConfig,
  platformOs,
  returnFocusElement,
  onCommitSnapshot,
  onShowAlert,
  onOpsUnauthorized,
  onOpenRotatePrimary,
  onClose,
}: ProxyKeysModalProps) {
  const [createName, setCreateName] = useState("");
  const [creating, setCreating] = useState(false);
  const [createdBanner, setCreatedBanner] = useState<CreatedProxyKeyBanner | null>(null);
  const [alertError, setAlertError] = useState<string | null>(null);
  const [copyingPrimary, setCopyingPrimary] = useState(false);
  const [copyingKeyIds, setCopyingKeyIds] = useState<Set<string>>(() => new Set());
  const [togglingKeyIds, setTogglingKeyIds] = useState<Set<string>>(() => new Set());
  const [inlineMode, setInlineMode] = useState<ProxyKeysInlineMode>(null);
  const [inlinePending, setInlinePending] = useState<ProxyKeysInlinePending>(null);

  const mountedRef = useRef(true);
  const sessionIdRef = useRef(0);
  const creatingRef = useRef(false);
  const copyingPrimaryRef = useRef(false);
  const copyingKeyIdsRef = useRef(new Set<string>());
  const togglingKeyIdsRef = useRef(new Set<string>());
  const inlinePendingRef = useRef<ProxyKeysInlinePending>(null);
  const focusRafRef = useRef<number | null>(null);
  const modalStackRef = useRef<HTMLDivElement | null>(null);
  const extraKeysRef = useRef<readonly ProxyApiKeyMeta[]>(proxyConfig.extraKeys);

  useEffect(() => {
    extraKeysRef.current = proxyConfig.extraKeys;
  }, [proxyConfig.extraKeys]);

  const modalFlags = computeProxyKeysModalFlags({
    creating,
    togglingKeyIds,
    inlinePending,
    extraKeyCount: proxyConfig.extraKeys.length,
  });

  const isWritePendingNow = useCallback(
    () =>
      creatingRef.current ||
      togglingKeyIdsRef.current.size > 0 ||
      inlinePendingRef.current !== null,
    [],
  );

  useEffect(() => {
    mountedRef.current = true;
    sessionIdRef.current += 1;
    return () => {
      mountedRef.current = false;
      sessionIdRef.current += 1;
      if (
        focusRafRef.current !== null &&
        typeof window !== "undefined" &&
        typeof window.cancelAnimationFrame === "function"
      ) {
        window.cancelAnimationFrame(focusRafRef.current);
      }
      focusRafRef.current = null;
    };
  }, []);

  const focusWithinModal = useCallback((selector: string) => {
    if (
      focusRafRef.current !== null &&
      typeof window !== "undefined" &&
      typeof window.cancelAnimationFrame === "function"
    ) {
      window.cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    const runFocus = () => {
      focusRafRef.current = null;
      if (!mountedRef.current) return;
      const modal =
        modalStackRef.current ??
        document.querySelector<HTMLElement>('[data-testid="codex-proxy-keys-modal"]');
      const isFocusable = (el: HTMLElement | null | undefined): el is HTMLElement =>
        Boolean(el && !("disabled" in el && (el as HTMLButtonElement).disabled));
      const target = modal?.querySelector<HTMLElement>(selector);
      if (isFocusable(target)) {
        target.focus();
      } else if (selector !== '[data-testid="proxy-key-name-input"]') {
        const fallback = modal?.querySelector<HTMLElement>(
          '[data-testid="proxy-key-name-input"]',
        );
        if (isFocusable(fallback)) {
          fallback.focus();
        }
      }
    };
    if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
      focusRafRef.current = window.requestAnimationFrame(runFocus);
    } else {
      runFocus();
    }
  }, []);

  useEffect(() => {
    if (
      createdBanner &&
      !proxyConfig.extraKeys.some((item) => item.id === createdBanner.keyId)
    ) {
      setCreatedBanner(null);
    }
  }, [createdBanner, proxyConfig.extraKeys]);

  useEffect(() => {
    const decision = decideRemovedInlineRowEffect({
      inlineMode,
      inlinePending: inlinePendingRef.current,
      extraKeys: proxyConfig.extraKeys,
    });
    if (!decision.closeInlineMode) return;
    const removedId = inlineMode?.keyId;
    setInlineMode((prev) => (prev?.keyId === removedId ? null : prev));
    if (decision.focusSelector) {
      focusWithinModal(decision.focusSelector);
    }
  }, [inlineMode, proxyConfig.extraKeys, focusWithinModal]);

  const handleEscapeKey = useCallback(() => {
    const decision = decideProxyKeysEscape({
      inlineMode,
      inlinePending: inlinePendingRef.current,
      hasPendingWrite: isWritePendingNow(),
    });
    if (decision.action === "ignore") {
      return;
    }
    if (decision.action === "cancel_inline") {
      setInlineMode(null);
      focusWithinModal(decision.returnFocusSelector);
      return;
    }
    onClose();
  }, [inlineMode, focusWithinModal, isWritePendingNow, onClose]);

  const handleCopyPrimary = async () => {
    if (copyingPrimaryRef.current) return;
    copyingPrimaryRef.current = true;
    setCopyingPrimary(true);
    const callSessionId = sessionIdRef.current;
    try {
      await executeSessionGuardedReveal({
        sessionId: callSessionId,
        getCurrentSessionId: () => sessionIdRef.current,
        isMounted: () => mountedRef.current,
        invokeReveal: () => api.revealProxyApiKey(),
        copySecret: copyTextToClipboard,
        onSuccessToast: (msg) => onShowAlert(msg, "success"),
        onErrorAlert: (msg) => setAlertError(msg),
        onUnauthorized: () => {
          onClose();
          onOpsUnauthorized?.();
        },
        extractPayload: extractErrorPayload,
        errorContext: "proxy_key",
        platformOs,
      });
    } finally {
      copyingPrimaryRef.current = false;
      if (mountedRef.current) {
        setCopyingPrimary(false);
      }
    }
  };

  const submitCreateKey = async () => {
    const decision = decideCreateProxyKeySubmit({
      creating: creatingRef.current,
      extraKeyCount: proxyConfig.extraKeys.length,
      rawName: createName,
    });
    if (decision.action === "ignore") return;
    if (decision.action === "error") {
      setAlertError(decision.message);
      return;
    }

    creatingRef.current = true;
    setCreating(true);
    setAlertError(null);
    const callSessionId = sessionIdRef.current;
    try {
      const res = await api.createProxyApiKey({ name: decision.trimmedName });
      onCommitSnapshot(res.snapshot);
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        setCreateName("");
        setCreatedBanner({
          keyId: res.key.id,
          fallbackName: res.key.name,
          secret: res.secret,
        });
        onShowAlert(formatMsg("MSG36", { keyName: res.key.name }), "success");
      }
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onClose();
        onOpsUnauthorized?.();
        return;
      }
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        setAlertError(mapErrorToMessage("proxy_key_create", payload, { platformOs }));
      }
    } finally {
      creatingRef.current = false;
      if (mountedRef.current) {
        setCreating(false);
      }
    }
  };

  const handleCopyCreatedSecret = async (secret: string) => {
    const callSessionId = sessionIdRef.current;
    try {
      await copyTextToClipboard(secret);
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        onShowAlert(MESSAGES.MSG06, "success");
      }
    } catch {
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        setAlertError("Failed to copy API Key to clipboard.");
      }
    }
  };

  const handleCopyExtraKey = async (keyId: string) => {
    if (copyingKeyIdsRef.current.has(keyId)) return;
    copyingKeyIdsRef.current.add(keyId);
    setCopyingKeyIds((prev) => new Set(prev).add(keyId));
    const callSessionId = sessionIdRef.current;
    try {
      await executeSessionGuardedReveal({
        sessionId: callSessionId,
        getCurrentSessionId: () => sessionIdRef.current,
        isMounted: () => mountedRef.current,
        invokeReveal: () => api.revealProxyExtraKey({ keyId }),
        copySecret: copyTextToClipboard,
        onSuccessToast: (msg) => onShowAlert(msg, "success"),
        onErrorAlert: (msg) => setAlertError(msg),
        onUnauthorized: () => {
          onClose();
          onOpsUnauthorized?.();
        },
        extractPayload: extractErrorPayload,
        errorContext: "proxy_key_reveal",
        platformOs,
      });
    } finally {
      copyingKeyIdsRef.current.delete(keyId);
      if (mountedRef.current) {
        setCopyingKeyIds((prev) => {
          const next = new Set(prev);
          next.delete(keyId);
          return next;
        });
      }
    }
  };

  const handleToggleExtraKey = async (keyMeta: ProxyApiKeyMeta) => {
    const keyId = keyMeta.id;
    if (
      togglingKeyIdsRef.current.has(keyId) ||
      inlineMode?.keyId === keyId
    ) {
      return;
    }
    togglingKeyIdsRef.current.add(keyId);
    setTogglingKeyIds((prev) => new Set(prev).add(keyId));
    setAlertError(null);
    const callSessionId = sessionIdRef.current;
    try {
      const next = await api.setProxyKeyEnabled({
        keyId,
        enabled: !keyMeta.enabled,
      });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onClose();
        onOpsUnauthorized?.();
        return;
      }
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        setAlertError(mapErrorToMessage("proxy_key_toggle", payload, { platformOs }));
      }
    } finally {
      togglingKeyIdsRef.current.delete(keyId);
      if (mountedRef.current) {
        setTogglingKeyIds((prev) => {
          const next = new Set(prev);
          next.delete(keyId);
          return next;
        });
      }
    }
  };

  const startInlineRename = (keyMeta: ProxyApiKeyMeta) => {
    if (
      togglingKeyIdsRef.current.has(keyMeta.id) ||
      inlinePendingRef.current !== null
    ) {
      return;
    }
    setAlertError(null);
    setInlineMode({
      kind: "rename",
      keyId: keyMeta.id,
      draftName: keyMeta.name,
    });
    focusWithinModal(`[data-testid="proxy-key-rename-${keyMeta.id}-input"]`);
  };

  const handleSaveRename = async (keyId: string, draftName: string) => {
    if (inlinePendingRef.current !== null) return;
    const check = validateProxyKeyName(draftName);
    if (!check.ok) {
      setAlertError(check.message);
      focusWithinModal(`[data-testid="proxy-key-rename-${keyId}-input"]`);
      return;
    }

    const pending: ProxyKeysInlinePending = { kind: "rename", keyId };
    inlinePendingRef.current = pending;
    setInlinePending(pending);
    setAlertError(null);
    const callSessionId = sessionIdRef.current;

    try {
      const next = await api.renameProxyExtraKey({
        keyId,
        name: check.value,
      });
      onCommitSnapshot(next);
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        if (inlinePendingRef.current?.keyId === keyId) {
          inlinePendingRef.current = null;
        }
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
        setInlineMode((prev) => (prev?.keyId === keyId ? null : prev));
        onShowAlert(formatMsg("MSG37", { keyName: check.value }), "success");
        focusWithinModal(`[data-testid="proxy-key-rename-${keyId}-btn"]`);
      }
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onClose();
        onOpsUnauthorized?.();
        return;
      }
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        if (inlinePendingRef.current?.keyId === keyId) {
          inlinePendingRef.current = null;
        }
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
        const outcome = decideRenameErrorOutcome(
          payload,
          keyId,
          extraKeysRef.current,
          platformOs,
        );
        setAlertError(outcome.alertMessage);
        if (!outcome.keepInline) {
          setInlineMode((prev) => (prev?.keyId === keyId ? null : prev));
        }
        focusWithinModal(outcome.focusSelector);
      }
    } finally {
      if (mountedRef.current && inlinePendingRef.current?.keyId === keyId) {
        inlinePendingRef.current = null;
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
      }
    }
  };

  const startInlineDelete = (keyMeta: ProxyApiKeyMeta) => {
    if (
      togglingKeyIdsRef.current.has(keyMeta.id) ||
      inlinePendingRef.current !== null
    ) {
      return;
    }
    setAlertError(null);
    setInlineMode({ kind: "delete", keyId: keyMeta.id });
    focusWithinModal(`[data-testid="proxy-key-delete-${keyMeta.id}-cancel-btn"]`);
  };

  const handleConfirmDelete = async (keyMeta: ProxyApiKeyMeta) => {
    if (inlinePendingRef.current !== null) return;
    const keyId = keyMeta.id;
    const pending: ProxyKeysInlinePending = { kind: "delete", keyId };
    inlinePendingRef.current = pending;
    setInlinePending(pending);
    setAlertError(null);
    const callSessionId = sessionIdRef.current;

    try {
      const next = await api.deleteProxyExtraKey({ keyId });
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        if (inlinePendingRef.current?.keyId === keyId) {
          inlinePendingRef.current = null;
        }
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
        setInlineMode((prev) => (prev?.keyId === keyId ? null : prev));
        setCreatedBanner((prev) => (prev?.keyId === keyId ? null : prev));
        onShowAlert(formatMsg("MSG38", { keyName: keyMeta.name }), "success");
        focusWithinModal('[data-testid="proxy-key-name-input"]');
      }
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onClose();
        onOpsUnauthorized?.();
        return;
      }
      if (mountedRef.current && sessionIdRef.current === callSessionId) {
        if (inlinePendingRef.current?.keyId === keyId) {
          inlinePendingRef.current = null;
        }
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
        const outcome = decideDeleteErrorOutcome(
          payload,
          keyId,
          extraKeysRef.current,
          platformOs,
        );
        setAlertError(outcome.alertMessage);
        if (!outcome.keepInline) {
          setInlineMode((prev) => (prev?.keyId === keyId ? null : prev));
        }
        focusWithinModal(outcome.focusSelector);
      }
    } finally {
      if (mountedRef.current && inlinePendingRef.current?.keyId === keyId) {
        inlinePendingRef.current = null;
        setInlinePending((prev) => (prev?.keyId === keyId ? null : prev));
      }
    }
  };

  const primaryMasked = `${proxyConfig.keyPrefix}••••${proxyConfig.keyLast4}`;
  const bannerDisplay = resolveCreatedBannerDisplay(
    createdBanner,
    proxyConfig.extraKeys,
  );

  return (
    <Modal
      title="Proxy API Keys"
      subtitle="Primary Key is always active; create up to 20 Secondary Keys for LAN or per-device access."
      testId="codex-proxy-keys-modal"
      dialogClassName="modal-dialog--wide"
      closeButtonTestId="codex-proxy-keys-close-btn"
      closeButtonAriaLabel="Close proxy keys manager"
      keepCloseButtonWhenDisabled={true}
      closeDisabled={modalFlags.closeDisabled}
      closeOnBackdrop={!modalFlags.closeDisabled}
      initialFocusSelector='[data-testid="proxy-key-name-input"]'
      returnFocusElement={returnFocusElement}
      onEscape={handleEscapeKey}
      onClose={() => {
        if (!isWritePendingNow()) {
          onClose();
        }
      }}
    >
      <div className="proxy-keys-stack" ref={modalStackRef}>
        <ProxyKeyCreateForm
          createName={createName}
          creating={creating}
          modalFlags={modalFlags}
          onChangeName={(value) => {
            setCreateName(value);
            if (alertError) setAlertError(null);
          }}
          onSubmitCreate={() => void submitCreateKey()}
        />

        {modalFlags.isAtLimit ? (
          <div className="proxy-key-limit-hint" data-testid="proxy-key-limit-hint">
            {MESSAGES.MSG34}
          </div>
        ) : null}

        {alertError ? (
          <div
            className="inline-alert"
            role="alert"
            data-testid="codex-proxy-keys-alert"
          >
            <AlertCircle size={14} />
            <span>{alertError}</span>
          </div>
        ) : null}

        {bannerDisplay ? (
          <div
            className="proxy-key-created-banner"
            data-testid="proxy-key-created-banner"
          >
            <div className="proxy-key-created-head">
              <span className="proxy-key-created-title">
                New API key created: <strong>{bannerDisplay.name}</strong>
              </span>
              <button
                type="button"
                className="btn btn--primary btn--sm"
                data-testid="proxy-key-created-copy-btn"
                aria-label="Copy created API key"
                onClick={() => void handleCopyCreatedSecret(bannerDisplay.secret)}
              >
                <Copy size={12} />
                <span>Copy</span>
              </button>
            </div>
            <code className="proxy-key-created-secret mono tabular">
              {bannerDisplay.secret}
            </code>
          </div>
        ) : null}

        {/* Primary Key Row */}
        <div className="proxy-key-list">
          <div className="proxy-key-row proxy-key-row--primary" data-testid="proxy-key-primary-row">
            <div className="proxy-key-info">
              <div className="proxy-key-title-row">
                <KeyRound size={13} />
                <span className="proxy-key-name">Primary Key</span>
                <span className="status-pill status-pill--ok">Primary</span>
              </div>
              <div className="proxy-key-meta-line mono tabular">
                {primaryMasked}
              </div>
            </div>
            <div className="proxy-key-actions">
              <button
                type="button"
                className="icon-btn"
                data-testid="proxy-key-primary-copy-btn"
                aria-label="Copy primary API key"
                disabled={copyingPrimary}
                onClick={() => void handleCopyPrimary()}
              >
                <Copy size={13} />
              </button>
              <button
                type="button"
                className="btn btn--sm"
                data-testid="proxy-key-primary-rotate-btn"
                aria-label="Rotate primary API key"
                disabled={modalFlags.rotateDisabled}
                onClick={onOpenRotatePrimary}
              >
                <RotateCw size={12} />
                <span>Rotate</span>
              </button>
            </div>
          </div>

          {/* Secondary Keys List */}
          {proxyConfig.extraKeys.length === 0 ? (
            <div className="proxy-key-empty" data-testid="proxy-key-extra-empty">
              Chưa có API key phụ nào. Bạn có thể tạo key riêng cho từng thiết bị truy cập qua LAN.
            </div>
          ) : (
            proxyConfig.extraKeys.map((keyMeta) => {
              const rowLocks = computeProxyKeyRowLocks({
                keyId: keyMeta.id,
                togglingKeyIds,
                inlineMode,
                inlinePending,
                copyingKeyIds,
              });
              const maskedExtra = `${keyMeta.keyPrefix}••••${keyMeta.keyLast4}`;
              const lastUsedLabel = formatRelativeTime(keyMeta.lastUsedAt);

              return (
                <div
                  key={keyMeta.id}
                  className={`proxy-key-row ${!keyMeta.enabled ? "proxy-key-row--disabled" : ""}`}
                  data-testid={`proxy-key-row-${keyMeta.id}`}
                >
                  <div className="proxy-key-main-row">
                    <div className="proxy-key-info">
                      <div className="proxy-key-title-row">
                        <span className="proxy-key-name">{keyMeta.name}</span>
                        {!keyMeta.enabled ? (
                          <span className="status-pill status-pill--warn">Disabled</span>
                        ) : null}
                      </div>
                      <div className="proxy-key-meta-line mono tabular">
                        <span>{maskedExtra}</span>
                        <span>·</span>
                        <span title={keyMeta.lastUsedAt ?? "Never"}>
                          Last used: {lastUsedLabel}
                        </span>
                      </div>
                    </div>

                    <div className="proxy-key-actions">
                      <button
                        type="button"
                        className="icon-btn"
                        data-testid={`proxy-key-copy-${keyMeta.id}-btn`}
                        aria-label={`Copy API key ${keyMeta.name}`}
                        disabled={rowLocks.copyDisabled}
                        onClick={() => void handleCopyExtraKey(keyMeta.id)}
                      >
                        <Copy size={13} />
                      </button>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={keyMeta.enabled}
                        aria-label={`Toggle API key ${keyMeta.name}`}
                        data-testid={`proxy-key-toggle-${keyMeta.id}-btn`}
                        className={`switch ${keyMeta.enabled ? "switch--on" : ""}`}
                        disabled={rowLocks.toggleDisabled}
                        onClick={() => void handleToggleExtraKey(keyMeta)}
                      >
                        <span className="switch-thumb" />
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        data-testid={`proxy-key-rename-${keyMeta.id}-btn`}
                        aria-label={`Rename API key ${keyMeta.name}`}
                        disabled={rowLocks.renameTriggerDisabled}
                        onClick={() => startInlineRename(keyMeta)}
                      >
                        <Pencil size={13} />
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        data-testid={`proxy-key-delete-${keyMeta.id}-btn`}
                        aria-label={`Delete API key ${keyMeta.name}`}
                        disabled={rowLocks.deleteTriggerDisabled}
                        onClick={() => startInlineDelete(keyMeta)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>

                  {rowLocks.isInlineRenameOpen && inlineMode?.kind === "rename" ? (
                    <form
                      className="proxy-key-inline-panel"
                      noValidate
                      onSubmit={(e) => {
                        e.preventDefault();
                        void handleSaveRename(keyMeta.id, inlineMode.draftName);
                      }}
                    >
                      <input
                        type="text"
                        className="text-input proxy-key-inline-input"
                        data-testid={`proxy-key-rename-${keyMeta.id}-input`}
                        aria-label={`New name for API key ${keyMeta.name}`}
                        value={inlineMode.draftName}
                        disabled={rowLocks.renameControlsDisabled}
                        onChange={(e) => {
                          const nextVal = e.target.value;
                          setInlineMode((prev) =>
                            prev?.kind === "rename" && prev.keyId === keyMeta.id
                              ? { ...prev, draftName: nextVal }
                              : prev,
                          );
                          if (alertError) setAlertError(null);
                        }}
                      />
                      <div className="proxy-key-inline-actions">
                        <button
                          type="submit"
                          className="btn btn--primary btn--sm"
                          data-testid={`proxy-key-rename-${keyMeta.id}-save-btn`}
                          disabled={rowLocks.renameControlsDisabled}
                        >
                          <Check size={12} />
                          <span>Save</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm"
                          data-testid={`proxy-key-rename-${keyMeta.id}-cancel-btn`}
                          disabled={rowLocks.renameControlsDisabled}
                          onClick={() => {
                            setInlineMode(null);
                            setAlertError(null);
                            focusWithinModal(
                              `[data-testid="proxy-key-rename-${keyMeta.id}-btn"]`,
                            );
                          }}
                        >
                          <X size={12} />
                          <span>Cancel</span>
                        </button>
                      </div>
                    </form>
                  ) : null}

                  {rowLocks.isInlineDeleteOpen ? (
                    <div className="proxy-key-inline-panel proxy-key-inline-panel--danger">
                      <span className="proxy-key-delete-prompt">Delete?</span>
                      <div className="proxy-key-inline-actions">
                        <button
                          type="button"
                          className="btn btn--sm"
                          data-testid={`proxy-key-delete-${keyMeta.id}-cancel-btn`}
                          disabled={rowLocks.deleteControlsDisabled}
                          onClick={() => {
                            setInlineMode(null);
                            setAlertError(null);
                            focusWithinModal(
                              `[data-testid="proxy-key-delete-${keyMeta.id}-btn"]`,
                            );
                          }}
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          data-testid={`proxy-key-delete-${keyMeta.id}-confirm-btn`}
                          disabled={rowLocks.deleteControlsDisabled}
                          onClick={() => void handleConfirmDelete(keyMeta)}
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                  ) : null}
                </div>
              );
            })
          )}
        </div>
      </div>
    </Modal>
  );
}
