import { describe, expect, it, vi } from "vitest";
import type { AppSnapshot, CliSetupInfo } from "../types";
import {
  canTriggerCliUpdate,
  executeCliToolUpdate,
  getCliUpdateButtonState,
} from "./cliUpdate";

function makeCliSetup(overrides?: Partial<CliSetupInfo>): CliSetupInfo {
  return {
    toolId: "codex",
    binaryPath: "C:\\tools\\codex.cmd",
    defaultConfigDir: "C:\\Users\\test\\.codex",
    detected: true,
    version: "codex-cli 0.175.0",
    source: "default",
    latestVersion: "0.178.0",
    updateAvailable: true,
    versionCheckedAt: "2026-12-16T16:00:00Z",
    ...overrides,
  };
}

function makeSnapshot(codexSetup?: CliSetupInfo): AppSnapshot {
  return {
    codexAccounts: [],
    antigravityAccounts: [],
    activeAntigravityAccountId: null,
    enabledPoolCount: 0,
    totalCodexCount: 0,
    proxyConfig: {
      bindHost: "127.0.0.1",
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "abcd",
    },
    proxyStatus: {
      state: "stopped",
      baseUrl: "http://127.0.0.1:8783/v1",
      servingAccountId: null,
      servingAccountName: null,
      error: null,
    },
    settings: {
      autoStartProxy: true,
      autoRefreshCodexOauth: true,
      launchOnStartup: false,
      minimizeToTrayOnClose: true,
    },
    toolSetups: {
      codex: codexSetup ?? makeCliSetup(),
      antigravity: makeCliSetup({
        toolId: "antigravity",
        binaryPath: "C:\\tools\\agy.exe",
        defaultConfigDir: null,
        version: "1.6.0",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      }),
    },
    orphanSummary: {
      count: 0,
      totalSizeBytes: 0,
      totalSizeLabel: "0 B",
    },
    warnings: [],
  };
}

describe("cliUpdate helpers", () => {
  it("evaluates eligibility and button visibility/state cleanly for Codex and Antigravity", () => {
    const outdatedCodex = makeCliSetup({ updateAvailable: true });
    const upToDateCodex = makeCliSetup({ updateAvailable: false });
    const missingCodexWithStaleFlag = makeCliSetup({ detected: false, updateAvailable: true });
    const readyAgy = makeCliSetup({
      toolId: "antigravity",
      detected: true,
      updateAvailable: false,
      latestVersion: null,
    });
    const missingAgy = makeCliSetup({
      toolId: "antigravity",
      binaryPath: null,
      detected: false,
      version: null,
      updateAvailable: false,
      latestVersion: null,
    });

    expect(canTriggerCliUpdate("codex", outdatedCodex)).toBe(true);
    expect(canTriggerCliUpdate("codex", upToDateCodex)).toBe(false);
    expect(canTriggerCliUpdate("codex", missingCodexWithStaleFlag)).toBe(false);
    expect(canTriggerCliUpdate("antigravity", readyAgy)).toBe(true);
    expect(canTriggerCliUpdate("antigravity", missingAgy)).toBe(false);

    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: upToDateCodex,
        isUpdating: false,
        rowBusy: false,
      }),
    ).toEqual({
      visible: false,
      disabled: true,
      isPrimary: false,
      className: "btn btn--sm",
    });

    // Mid-flight snapshot flip to updateAvailable=false keeps Codex Updating button visible & emphasized.
    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: upToDateCodex,
        isUpdating: true,
        rowBusy: true,
      }),
    ).toEqual({
      visible: true,
      disabled: true,
      isPrimary: true,
      className: "btn btn--sm btn--primary",
    });

    expect(
      getCliUpdateButtonState({
        toolId: "antigravity",
        setup: readyAgy,
        isUpdating: false,
        rowBusy: false,
      }),
    ).toEqual({
      visible: true,
      disabled: false,
      isPrimary: false,
      className: "btn btn--sm",
    });

    expect(
      getCliUpdateButtonState({
        toolId: "antigravity",
        setup: missingAgy,
        isUpdating: false,
        rowBusy: false,
      }),
    ).toEqual({
      visible: true,
      disabled: true,
      isPrimary: false,
      className: "btn btn--sm",
    });
  });

  it("blocks disallowed Codex updates before IPC and clears updating state if updateAvailable flips mid-flight", async () => {
    const invokeUpdate = vi.fn();
    const onSetUpdating = vi.fn();
    const onClearError = vi.fn();
    const onSetError = vi.fn();
    const onCommitSnapshot = vi.fn();
    const onShowAlert = vi.fn();

    const blockedUpToDate = await executeCliToolUpdate({
      toolId: "codex",
      setup: makeCliSetup({ detected: true, updateAvailable: false }),
      updatingTools: new Set(),
      busyTools: new Set(),
      redetecting: false,
      onSetUpdating,
      onClearError,
      onSetError,
      onCommitSnapshot,
      onShowAlert,
      isMounted: () => true,
      invokeUpdate,
    });
    expect(blockedUpToDate).toBe(false);
    expect(invokeUpdate).not.toHaveBeenCalled();
    expect(onSetUpdating).not.toHaveBeenCalled();

    const blockedUndetected = await executeCliToolUpdate({
      toolId: "codex",
      setup: makeCliSetup({ detected: false, updateAvailable: true }),
      updatingTools: new Set(),
      busyTools: new Set(),
      redetecting: false,
      onSetUpdating,
      onClearError,
      onSetError,
      onCommitSnapshot,
      onShowAlert,
      isMounted: () => true,
      invokeUpdate,
    });
    expect(blockedUndetected).toBe(false);
    expect(invokeUpdate).not.toHaveBeenCalled();

    const updatedCodex = makeCliSetup({
      version: "codex-cli 0.178.0",
      latestVersion: "0.178.0",
      updateAvailable: false,
    });
    const nextSnap = makeSnapshot(updatedCodex);
    const setupRef = makeCliSetup({ updateAvailable: true });
    const updatingSet = new Set<"codex" | "antigravity">();
    const updateCalls: Array<{ toolId: string; updating: boolean }> = [];

    invokeUpdate.mockImplementation(async () => {
      // Simulate background snapshot-changed flipping updateAvailable -> false before CMD-27 resolves.
      setupRef.updateAvailable = false;
      expect(updatingSet.has("codex")).toBe(true);
      return {
        snapshot: nextSnap,
        message: "Updated Codex CLI (0.178.0).",
      };
    });

    const ok = await executeCliToolUpdate({
      toolId: "codex",
      setup: setupRef,
      updatingTools: updatingSet,
      busyTools: new Set(),
      redetecting: false,
      onSetUpdating: (id, busy) => {
        if (busy) {
          updatingSet.add(id);
        } else {
          updatingSet.delete(id);
        }
        updateCalls.push({ toolId: id, updating: busy });
      },
      onClearError,
      onSetError,
      onCommitSnapshot,
      onShowAlert,
      isMounted: () => true,
      invokeUpdate,
    });

    expect(ok).toBe(true);
    expect(updateCalls).toEqual([
      { toolId: "codex", updating: true },
      { toolId: "codex", updating: false },
    ]);
    expect(updatingSet.has("codex")).toBe(false);
    expect(onCommitSnapshot).toHaveBeenCalledWith(nextSnap);
    expect(onShowAlert).toHaveBeenCalledWith("Updated Codex CLI (0.178.0).", "success", false);

    invokeUpdate.mockReset();
    invokeUpdate.mockRejectedValue(new Error("boom"));
    const failed = await executeCliToolUpdate({
      toolId: "antigravity",
      setup: makeCliSetup({ toolId: "antigravity", detected: true, updateAvailable: false }),
      updatingTools: updatingSet,
      busyTools: new Set(),
      redetecting: false,
      onSetUpdating: (id, busy) => {
        if (busy) {
          updatingSet.add(id);
        } else {
          updatingSet.delete(id);
        }
      },
      onClearError,
      onSetError,
      onCommitSnapshot,
      onShowAlert,
      isMounted: () => false,
      invokeUpdate,
    });
    expect(failed).toBe(false);
    expect(updatingSet.has("antigravity")).toBe(false);
    expect(onSetError).not.toHaveBeenCalled();
    expect(onShowAlert).toHaveBeenCalledTimes(2);
  });
});
