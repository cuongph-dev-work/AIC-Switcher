import { describe, expect, it, vi } from "vitest";
import { IpcError } from "../tauri";
import type { ProxyApiKeyMeta } from "../types";
import { MESSAGES } from "./messages";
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
} from "./proxyKeysController";

function makeExtraKey(id: string, name = "Device"): ProxyApiKeyMeta {
  return {
    id,
    name,
    keyPrefix: "aisw_",
    keyLast4: "ab12",
    enabled: true,
    createdAt: "2026-12-18T00:00:00Z",
    lastUsedAt: null,
  };
}

describe("proxyKeysController", () => {
  it("prioritizes 20/20 cap MSG34 ahead of invalid name MSG33 and ignores concurrent submits", () => {
    expect(
      decideCreateProxyKeySubmit({
        creating: true,
        extraKeyCount: 20,
        rawName: "",
      }),
    ).toEqual({ action: "ignore" });

    expect(
      decideCreateProxyKeySubmit({
        creating: false,
        extraKeyCount: 20,
        rawName: "",
      }),
    ).toEqual({ action: "error", message: MESSAGES.MSG34 });

    expect(
      decideCreateProxyKeySubmit({
        creating: false,
        extraKeyCount: 19,
        rawName: "   ",
      }),
    ).toEqual({ action: "error", message: MESSAGES.MSG33 });

    expect(
      decideCreateProxyKeySubmit({
        creating: false,
        extraKeyCount: 19,
        rawName: "  MacBook Pro  ",
      }),
    ).toEqual({ action: "submit", trimmedName: "MacBook Pro" });
  });

  it("drops clipboard writes, toasts, and error alerts when modalSessionId changes before reveal settles", async () => {
    let currentSessionId = 1;
    let mounted = true;

    const copySecret = vi.fn(async () => undefined);
    const onSuccessToast = vi.fn();
    const onErrorAlert = vi.fn();
    const onUnauthorized = vi.fn();

    await executeSessionGuardedReveal({
      sessionId: 1,
      getCurrentSessionId: () => currentSessionId,
      isMounted: () => mounted,
      invokeReveal: async () => {
        currentSessionId = 2; // modal closed & reopened while IPC in flight
        return { secret: "aisw_secret_should_not_copy" };
      },
      copySecret,
      onSuccessToast,
      onErrorAlert,
      onUnauthorized,
      extractPayload: (e) => (e instanceof IpcError ? e.payload : { code: "ERR_UPSTREAM", message: "" }),
      errorContext: "proxy_key_reveal",
    });

    expect(copySecret).not.toHaveBeenCalled();
    expect(onSuccessToast).not.toHaveBeenCalled();
    expect(onErrorAlert).not.toHaveBeenCalled();
    expect(onUnauthorized).not.toHaveBeenCalled();

    // Error rejection after unmount must not trigger any alert in new session
    currentSessionId = 2;
    mounted = true;
    await executeSessionGuardedReveal({
      sessionId: 2,
      getCurrentSessionId: () => currentSessionId,
      isMounted: () => mounted,
      invokeReveal: async () => {
        mounted = false;
        throw new IpcError({ code: "ERR_NOT_FOUND", message: MESSAGES.MSG20 });
      },
      copySecret,
      onSuccessToast,
      onErrorAlert,
      onUnauthorized,
      extractPayload: (e) => (e instanceof IpcError ? e.payload : { code: "ERR_UPSTREAM", message: "" }),
      errorContext: "proxy_key_reveal",
    });

    expect(onErrorAlert).not.toHaveBeenCalled();
    expect(onUnauthorized).not.toHaveBeenCalled();

    // Active matching session writes clipboard and fires MSG06
    mounted = true;
    currentSessionId = 3;
    await executeSessionGuardedReveal({
      sessionId: 3,
      getCurrentSessionId: () => currentSessionId,
      isMounted: () => mounted,
      invokeReveal: async () => ({ secret: "aisw_valid_1234567890" }),
      copySecret,
      onSuccessToast,
      onErrorAlert,
      onUnauthorized,
      extractPayload: (e) => (e instanceof IpcError ? e.payload : { code: "ERR_UPSTREAM", message: "" }),
      errorContext: "proxy_key",
    });

    expect(copySecret).toHaveBeenCalledWith("aisw_valid_1234567890");
    expect(onSuccessToast).toHaveBeenCalledWith(MESSAGES.MSG06);
  });

  it("enforces symmetric row locking for toggle, inline rename/delete, and cross-row inline pending", () => {
    const k1RenameOpen = computeProxyKeyRowLocks({
      keyId: "pkey_1",
      togglingKeyIds: new Set(),
      inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "Old" },
      inlinePending: null,
    });
    expect(k1RenameOpen.toggleDisabled).toBe(true);
    expect(k1RenameOpen.deleteTriggerDisabled).toBe(true);
    expect(k1RenameOpen.copyDisabled).toBe(false);

    const k1DeleteOpen = computeProxyKeyRowLocks({
      keyId: "pkey_1",
      togglingKeyIds: new Set(),
      inlineMode: { kind: "delete", keyId: "pkey_1" },
      inlinePending: null,
    });
    expect(k1DeleteOpen.toggleDisabled).toBe(true);
    expect(k1DeleteOpen.renameTriggerDisabled).toBe(true);

    // Pending CMD-40/41 on pkey_1 locks pkey_1 controls AND cross-row Edit/Trash on pkey_2
    const k1Pending = computeProxyKeyRowLocks({
      keyId: "pkey_1",
      togglingKeyIds: new Set(),
      inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "New" },
      inlinePending: { kind: "rename", keyId: "pkey_1" },
    });
    const k2WhileK1Pending = computeProxyKeyRowLocks({
      keyId: "pkey_2",
      togglingKeyIds: new Set(),
      inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "New" },
      inlinePending: { kind: "rename", keyId: "pkey_1" },
    });
    expect(k1Pending.copyDisabled).toBe(true);
    expect(k1Pending.renameControlsDisabled).toBe(true);
    expect(k2WhileK1Pending.renameTriggerDisabled).toBe(true);
    expect(k2WhileK1Pending.deleteTriggerDisabled).toBe(true);
    expect(k2WhileK1Pending.toggleDisabled).toBe(false);

    const k1Toggling = computeProxyKeyRowLocks({
      keyId: "pkey_1",
      togglingKeyIds: new Set(["pkey_1"]),
      inlineMode: null,
      inlinePending: null,
    });
    expect(k1Toggling.toggleDisabled).toBe(true);
    expect(k1Toggling.renameTriggerDisabled).toBe(true);
    expect(k1Toggling.deleteTriggerDisabled).toBe(true);

    const flagsAtCap = computeProxyKeysModalFlags({
      creating: false,
      togglingKeyIds: new Set(),
      inlinePending: { kind: "delete", keyId: "pkey_1" },
      extraKeyCount: 20,
    });
    expect(flagsAtCap.isAtLimit).toBe(true);
    expect(flagsAtCap.createDisabled).toBe(true);
    expect(flagsAtCap.closeDisabled).toBe(true);
    expect(flagsAtCap.rotateDisabled).toBe(true);
  });

  it("handles 2-tier Escape, created banner sync, and rename/delete error focus targets", () => {
    expect(
      decideProxyKeysEscape({
        inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "A" },
        inlinePending: null,
        hasPendingWrite: true,
      }),
    ).toEqual({
      action: "cancel_inline",
      returnFocusSelector: '[data-testid="proxy-key-rename-pkey_1-btn"]',
    });

    expect(
      decideProxyKeysEscape({
        inlineMode: { kind: "delete", keyId: "pkey_1" },
        inlinePending: { kind: "delete", keyId: "pkey_1" },
        hasPendingWrite: true,
      }),
    ).toEqual({ action: "ignore" });

    expect(
      decideProxyKeysEscape({
        inlineMode: null,
        inlinePending: null,
        hasPendingWrite: false,
      }),
    ).toEqual({ action: "close_modal" });

    const banner = { keyId: "pkey_1", fallbackName: "Old", secret: "aisw_sec" };
    expect(resolveCreatedBannerDisplay(banner, [makeExtraKey("pkey_1", "Renamed")])).toEqual({
      keyId: "pkey_1",
      name: "Renamed",
      secret: "aisw_sec",
    });
    expect(resolveCreatedBannerDisplay(banner, [makeExtraKey("pkey_2", "Other")])).toBeNull();

    expect(
      decideRenameErrorOutcome(
        { code: "ERR_VALIDATION", message: MESSAGES.MSG33 },
        "pkey_1",
        [makeExtraKey("pkey_1")],
      ),
    ).toEqual({
      keepInline: true,
      alertMessage: MESSAGES.MSG33,
      focusSelector: '[data-testid="proxy-key-rename-pkey_1-input"]',
    });
    expect(
      decideRenameErrorOutcome(
        { code: "ERR_NOT_FOUND", message: MESSAGES.MSG20 },
        "pkey_1",
        [],
      ),
    ).toEqual({
      keepInline: false,
      alertMessage: MESSAGES.MSG20,
      focusSelector: '[data-testid="proxy-key-name-input"]',
    });

    expect(
      decideDeleteErrorOutcome(
        { code: "ERR_CREDENTIAL_STORE", message: "dpapi err" },
        "pkey_1",
        [makeExtraKey("pkey_1")],
      ),
    ).toEqual({
      keepInline: true,
      alertMessage: MESSAGES.MSG17,
      focusSelector: '[data-testid="proxy-key-delete-pkey_1-cancel-btn"]',
    });
    expect(
      decideDeleteErrorOutcome(
        { code: "ERR_NOT_FOUND", message: MESSAGES.MSG20 },
        "pkey_1",
        [makeExtraKey("pkey_1")],
      ),
    ).toEqual({
      keepInline: false,
      alertMessage: MESSAGES.MSG20,
      focusSelector: '[data-testid="proxy-key-delete-pkey_1-btn"]',
    });
  });

  it("handles Enter key fallback only when create button is disabled and not composing IME, and resolves button labels", () => {
    expect(
      shouldHandleCreateInputEnter({
        key: "Enter",
        isComposing: false,
        createDisabled: true,
      }),
    ).toBe(true);
    expect(
      shouldHandleCreateInputEnter({
        key: "Enter",
        isComposing: true,
        createDisabled: true,
      }),
    ).toBe(false);
    expect(
      shouldHandleCreateInputEnter({
        key: "Escape",
        isComposing: false,
        createDisabled: true,
      }),
    ).toBe(false);
    expect(
      shouldHandleCreateInputEnter({
        key: "Enter",
        isComposing: false,
        createDisabled: false,
      }),
    ).toBe(false);

    expect(resolveCreateButtonLabel({ isAtLimit: true, creating: false })).toBe(
      "Limit 20/20 reached",
    );
    expect(resolveCreateButtonLabel({ isAtLimit: true, creating: true })).toBe(
      "Limit 20/20 reached",
    );
    expect(resolveCreateButtonLabel({ isAtLimit: false, creating: true })).toBe("Creating...");
    expect(resolveCreateButtonLabel({ isAtLimit: false, creating: false })).toBe("Create");
  });

  it("defers focus cleanly when a removed inline row still has an active IPC in flight and falls back when absent on errors", () => {
    expect(
      decideRemovedInlineRowEffect({
        inlineMode: null,
        inlinePending: null,
        extraKeys: [],
      }),
    ).toEqual({
      closeInlineMode: false,
      focusSelector: null,
    });

    // Still present -> no-op
    expect(
      decideRemovedInlineRowEffect({
        inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "Old" },
        inlinePending: null,
        extraKeys: [makeExtraKey("pkey_1")],
      }),
    ).toEqual({
      closeInlineMode: false,
      focusSelector: null,
    });

    // Removed while idle -> close inline form and return focus to create input
    expect(
      decideRemovedInlineRowEffect({
        inlineMode: { kind: "delete", keyId: "pkey_1" },
        inlinePending: null,
        extraKeys: [],
      }),
    ).toEqual({
      closeInlineMode: true,
      focusSelector: '[data-testid="proxy-key-name-input"]',
    });

    // Removed by snapshot-changed while CMD-40/41 on pkey_1 is still pending -> close inlineMode only and defer focus until IPC settles
    expect(
      decideRemovedInlineRowEffect({
        inlineMode: { kind: "delete", keyId: "pkey_1" },
        inlinePending: { kind: "delete", keyId: "pkey_1" },
        extraKeys: [],
      }),
    ).toEqual({
      closeInlineMode: true,
      focusSelector: null,
    });

    expect(
      decideRemovedInlineRowEffect({
        inlineMode: { kind: "rename", keyId: "pkey_1", draftName: "Renamed" },
        inlinePending: { kind: "rename", keyId: "pkey_1" },
        extraKeys: [],
      }),
    ).toEqual({
      closeInlineMode: true,
      focusSelector: null,
    });

    // Non-ERR_NOT_FOUND errors when row disappeared from snapshot -> close inline & focus create input
    for (const code of ["ERR_UPSTREAM", "ERR_CREDENTIAL_STORE", "ERR_VALIDATION"] as const) {
      const renameOut = decideRenameErrorOutcome(
        { code, message: "err" },
        "pkey_1",
        [],
      );
      expect(renameOut.keepInline).toBe(false);
      expect(renameOut.focusSelector).toBe('[data-testid="proxy-key-name-input"]');

      const deleteOut = decideDeleteErrorOutcome(
        { code, message: "err" },
        "pkey_1",
        [],
      );
      expect(deleteOut.keepInline).toBe(false);
      expect(deleteOut.focusSelector).toBe('[data-testid="proxy-key-name-input"]');
    }
  });
});
