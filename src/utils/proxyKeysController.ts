import type { ErrorPayload, ProxyApiKeyMeta, RevealProxyKeyResponse } from "../types";
import { mapErrorToMessage, MESSAGES } from "./messages";
import { MAX_PROXY_EXTRA_KEYS, validateProxyKeyName } from "./validation";

export type ProxyKeysInlineMode =
  | { kind: "rename"; keyId: string; draftName: string }
  | { kind: "delete"; keyId: string }
  | null;

export type ProxyKeysInlinePending = {
  kind: "rename" | "delete";
  keyId: string;
} | null;

export interface CreatedProxyKeyBanner {
  keyId: string;
  fallbackName: string;
  secret: string;
}

export interface ProxyKeysModalFlags {
  hasPendingWrite: boolean;
  hasInlineWritePending: boolean;
  isAtLimit: boolean;
  closeDisabled: boolean;
  rotateDisabled: boolean;
  createDisabled: boolean;
}

export interface ProxyKeyRowLocks {
  isToggling: boolean;
  isInlineRenameOpen: boolean;
  isInlineDeleteOpen: boolean;
  isInlineRenamePending: boolean;
  isInlineDeletePending: boolean;
  isAnyInlinePendingHere: boolean;
  toggleDisabled: boolean;
  renameTriggerDisabled: boolean;
  deleteTriggerDisabled: boolean;
  copyDisabled: boolean;
  renameControlsDisabled: boolean;
  deleteControlsDisabled: boolean;
}

export function computeProxyKeysModalFlags(params: {
  creating: boolean;
  togglingKeyIds: ReadonlySet<string>;
  inlinePending: ProxyKeysInlinePending;
  extraKeyCount: number;
}): ProxyKeysModalFlags {
  const hasInlineWritePending = params.inlinePending !== null;
  const hasPendingWrite =
    params.creating || params.togglingKeyIds.size > 0 || hasInlineWritePending;
  const isAtLimit = params.extraKeyCount >= MAX_PROXY_EXTRA_KEYS;
  return {
    hasPendingWrite,
    hasInlineWritePending,
    isAtLimit,
    closeDisabled: hasPendingWrite,
    rotateDisabled: hasPendingWrite,
    createDisabled: params.creating || isAtLimit,
  };
}

export function computeProxyKeyRowLocks(params: {
  keyId: string;
  togglingKeyIds: ReadonlySet<string>;
  inlineMode: ProxyKeysInlineMode;
  inlinePending: ProxyKeysInlinePending;
  copyingKeyIds?: ReadonlySet<string>;
}): ProxyKeyRowLocks {
  const isToggling = params.togglingKeyIds.has(params.keyId);
  const isInlineRenameOpen =
    params.inlineMode?.kind === "rename" && params.inlineMode.keyId === params.keyId;
  const isInlineDeleteOpen =
    params.inlineMode?.kind === "delete" && params.inlineMode.keyId === params.keyId;
  const isInlineRenamePending =
    params.inlinePending?.kind === "rename" &&
    params.inlinePending.keyId === params.keyId;
  const isInlineDeletePending =
    params.inlinePending?.kind === "delete" &&
    params.inlinePending.keyId === params.keyId;
  const isAnyInlinePendingHere = isInlineRenamePending || isInlineDeletePending;
  const hasAnyInlineWritePending = params.inlinePending !== null;
  const isCopying = params.copyingKeyIds?.has(params.keyId) ?? false;

  return {
    isToggling,
    isInlineRenameOpen,
    isInlineDeleteOpen,
    isInlineRenamePending,
    isInlineDeletePending,
    isAnyInlinePendingHere,
    toggleDisabled: isToggling || isInlineRenameOpen || isInlineDeleteOpen,
    renameTriggerDisabled: isToggling || isInlineDeleteOpen || hasAnyInlineWritePending,
    deleteTriggerDisabled: isToggling || isInlineRenameOpen || hasAnyInlineWritePending,
    copyDisabled: isAnyInlinePendingHere || isCopying,
    renameControlsDisabled: isInlineRenamePending,
    deleteControlsDisabled: isInlineDeletePending,
  };
}

export type CreateSubmitDecision =
  | { action: "ignore" }
  | { action: "error"; message: string }
  | { action: "submit"; trimmedName: string };

export function decideCreateProxyKeySubmit(params: {
  creating: boolean;
  extraKeyCount: number;
  rawName: string;
}): CreateSubmitDecision {
  if (params.creating) {
    return { action: "ignore" };
  }
  if (params.extraKeyCount >= MAX_PROXY_EXTRA_KEYS) {
    return { action: "error", message: MESSAGES.MSG34 };
  }
  const check = validateProxyKeyName(params.rawName);
  if (!check.ok) {
    return { action: "error", message: check.message };
  }
  return { action: "submit", trimmedName: check.value };
}

export function shouldHandleCreateInputEnter(params: {
  key: string;
  isComposing?: boolean;
  createDisabled: boolean;
}): boolean {
  return params.key === "Enter" && !params.isComposing && params.createDisabled;
}

export function resolveCreateButtonLabel(params: {
  isAtLimit: boolean;
  creating: boolean;
}): string {
  if (params.isAtLimit) {
    return `Limit ${MAX_PROXY_EXTRA_KEYS}/${MAX_PROXY_EXTRA_KEYS} reached`;
  }
  if (params.creating) {
    return "Creating...";
  }
  return "Create";
}

export interface RemovedInlineRowEffectDecision {
  closeInlineMode: boolean;
  focusSelector: string | null;
}

export function decideRemovedInlineRowEffect(params: {
  inlineMode: ProxyKeysInlineMode;
  inlinePending: ProxyKeysInlinePending;
  extraKeys: readonly ProxyApiKeyMeta[];
}): RemovedInlineRowEffectDecision {
  if (
    !params.inlineMode ||
    params.extraKeys.some((item) => item.id === params.inlineMode?.keyId)
  ) {
    return { closeInlineMode: false, focusSelector: null };
  }
  const isSameRowPending = params.inlinePending?.keyId === params.inlineMode.keyId;
  return {
    closeInlineMode: true,
    focusSelector: isSameRowPending ? null : '[data-testid="proxy-key-name-input"]',
  };
}

export type ProxyKeysEscapeDecision =
  | { action: "ignore" }
  | { action: "cancel_inline"; returnFocusSelector: string }
  | { action: "close_modal" };

export function decideProxyKeysEscape(params: {
  inlineMode: ProxyKeysInlineMode;
  inlinePending: ProxyKeysInlinePending;
  hasPendingWrite: boolean;
}): ProxyKeysEscapeDecision {
  if (params.inlineMode !== null) {
    if (params.inlinePending !== null) {
      return { action: "ignore" };
    }
    if (params.inlineMode.kind === "rename") {
      return {
        action: "cancel_inline",
        returnFocusSelector: `[data-testid="proxy-key-rename-${params.inlineMode.keyId}-btn"]`,
      };
    }
    return {
      action: "cancel_inline",
      returnFocusSelector: `[data-testid="proxy-key-delete-${params.inlineMode.keyId}-btn"]`,
    };
  }
  if (params.hasPendingWrite) {
    return { action: "ignore" };
  }
  return { action: "close_modal" };
}

export async function executeSessionGuardedReveal(params: {
  sessionId: number;
  getCurrentSessionId: () => number;
  isMounted: () => boolean;
  invokeReveal: () => Promise<RevealProxyKeyResponse>;
  copySecret: (secret: string) => Promise<void>;
  onSuccessToast: (message: string) => void;
  onErrorAlert: (message: string) => void;
  onUnauthorized?: () => void;
  extractPayload: (err: unknown) => ErrorPayload;
  errorContext: "proxy_key" | "proxy_key_reveal";
  platformOs?: "windows" | "macos";
}): Promise<void> {
  const isSessionAlive = () =>
    params.isMounted() && params.getCurrentSessionId() === params.sessionId;

  if (!isSessionAlive()) {
    return;
  }

  let secret: string;
  try {
    const res = await params.invokeReveal();
    if (!isSessionAlive()) {
      return;
    }
    secret = res.secret;
  } catch (err: unknown) {
    if (!isSessionAlive()) {
      return;
    }
    const payload = params.extractPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      params.onUnauthorized?.();
      return;
    }
    params.onErrorAlert(
      mapErrorToMessage(params.errorContext, payload, {
        platformOs: params.platformOs,
      }),
    );
    return;
  }

  try {
    await params.copySecret(secret);
    if (!isSessionAlive()) {
      return;
    }
    params.onSuccessToast(MESSAGES.MSG06);
  } catch {
    if (!isSessionAlive()) {
      return;
    }
    params.onErrorAlert("Failed to copy API Key to clipboard.");
  }
}

export function resolveCreatedBannerDisplay(
  banner: CreatedProxyKeyBanner | null,
  extraKeys: readonly ProxyApiKeyMeta[],
): { keyId: string; name: string; secret: string } | null {
  if (!banner) return null;
  const live = extraKeys.find((k) => k.id === banner.keyId);
  if (!live) return null;
  return {
    keyId: live.id,
    name: live.name || banner.fallbackName,
    secret: banner.secret,
  };
}

export function decideRenameErrorOutcome(
  payload: ErrorPayload,
  keyId: string,
  extraKeys: readonly ProxyApiKeyMeta[],
  platformOs?: "windows" | "macos",
): { keepInline: boolean; alertMessage: string; focusSelector: string } {
  const alertMessage = mapErrorToMessage("proxy_key_rename", payload, { platformOs });
  const existsInSnapshot = extraKeys.some((k) => k.id === keyId);
  if (!existsInSnapshot) {
    return {
      keepInline: false,
      alertMessage,
      focusSelector: '[data-testid="proxy-key-name-input"]',
    };
  }
  if (payload.code === "ERR_NOT_FOUND") {
    return {
      keepInline: false,
      alertMessage,
      focusSelector: `[data-testid="proxy-key-rename-${keyId}-btn"]`,
    };
  }
  return {
    keepInline: true,
    alertMessage,
    focusSelector: `[data-testid="proxy-key-rename-${keyId}-input"]`,
  };
}

export function decideDeleteErrorOutcome(
  payload: ErrorPayload,
  keyId: string,
  extraKeys: readonly ProxyApiKeyMeta[],
  platformOs?: "windows" | "macos",
): { keepInline: boolean; alertMessage: string; focusSelector: string } {
  const alertMessage = mapErrorToMessage("proxy_key_delete", payload, { platformOs });
  const existsInSnapshot = extraKeys.some((k) => k.id === keyId);
  if (!existsInSnapshot) {
    return {
      keepInline: false,
      alertMessage,
      focusSelector: '[data-testid="proxy-key-name-input"]',
    };
  }
  if (payload.code === "ERR_NOT_FOUND") {
    return {
      keepInline: false,
      alertMessage,
      focusSelector: `[data-testid="proxy-key-delete-${keyId}-btn"]`,
    };
  }
  return {
    keepInline: true,
    alertMessage,
    focusSelector: `[data-testid="proxy-key-delete-${keyId}-cancel-btn"]`,
  };
}
