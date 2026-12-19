import { describe, expect, it, vi } from "vitest";
import { mapErrorToMessage } from "./messages";
import type { AppSnapshot, CliSetupInfo, ToolId } from "../types";
import {
  canTriggerCliUpdate,
  executeCliToolUpdate,
  getCliUpdateButtonState,
  type ExecuteCliToolUpdateParams,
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
      allowLan: false,
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "abcd",
      extraKeys: [],
    },
    proxyStatus: {
      state: "stopped",
      baseUrl: "http://127.0.0.1:8783/v1",
      lanBaseUrls: [],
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
    platformCapabilities: {
      os: "windows",
      arch: "x64",
      supportsCodex: true,
      supportsAgyLogin: true,
      supportsAgySwitch: true,
      supportsLaunchAtLogin: true,
      supportsNotifications: true,
      supportsCliUpdate: { codex: true, agy: true },
      usesNativeWindowControls: false,
    },
  };
}

function createRunnerDeps(overrides?: Partial<ExecuteCliToolUpdateParams>) {
  const updatingTools = new Set<ToolId>();
  const busyTools = new Set<ToolId>();
  const onSetUpdating = vi.fn((toolId: ToolId, updating: boolean) => {
    if (updating) {
      updatingTools.add(toolId);
    } else {
      updatingTools.delete(toolId);
    }
  });
  const onClearError = vi.fn();
  const onSetError = vi.fn();
  const onCommitSnapshot = vi.fn();
  const onShowAlert = vi.fn();
  const invokeUpdate = vi.fn();

  const params: ExecuteCliToolUpdateParams = {
    toolId: "codex",
    setup: makeCliSetup(),
    updatingTools,
    busyTools,
    redetecting: false,
    onSetUpdating,
    onClearError,
    onSetError,
    onCommitSnapshot,
    onShowAlert,
    isMounted: () => true,
    invokeUpdate,
    ...overrides,
  };

  return {
    params,
    updatingTools,
    busyTools,
    onSetUpdating,
    onClearError,
    onSetError,
    onCommitSnapshot,
    onShowAlert,
    invokeUpdate,
  };
}

describe("canTriggerCliUpdate", () => {
  it("allows outdated detected Codex and any detected Antigravity, blocking missing or up-to-date Codex", () => {
    expect(canTriggerCliUpdate("codex", makeCliSetup({ detected: true, updateAvailable: true }))).toBe(true);
    expect(canTriggerCliUpdate("codex", makeCliSetup({ detected: true, updateAvailable: false }))).toBe(false);
    expect(canTriggerCliUpdate("codex", makeCliSetup({ detected: false, updateAvailable: true }))).toBe(false);
    expect(
      canTriggerCliUpdate(
        "antigravity",
        makeCliSetup({ toolId: "antigravity", detected: true, updateAvailable: false, latestVersion: null }),
      ),
    ).toBe(true);
    expect(
      canTriggerCliUpdate(
        "antigravity",
        makeCliSetup({ toolId: "antigravity", detected: false, binaryPath: null, updateAvailable: false, latestVersion: null }),
      ),
    ).toBe(false);
  });
});

describe("getCliUpdateButtonState", () => {
  const outdatedCodex = makeCliSetup({ detected: true, updateAvailable: true });
  const upToDateCodex = makeCliSetup({ detected: true, updateAvailable: false });
  const missingStaleCodex = makeCliSetup({ detected: false, updateAvailable: true });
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

  it("handles Codex idle, busy, hidden, and mid-flight states accurately", () => {
    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: outdatedCodex,
        isUpdating: false,
        rowBusy: false,
      }),
    ).toEqual({
      visible: true,
      disabled: false,
      isPrimary: true,
    });

    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: outdatedCodex,
        isUpdating: false,
        rowBusy: true,
      }),
    ).toEqual({
      visible: true,
      disabled: true,
      isPrimary: true,
    });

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
    });

    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: missingStaleCodex,
        isUpdating: false,
        rowBusy: false,
      }),
    ).toEqual({
      visible: false,
      disabled: true,
      isPrimary: false,
    });

    // Self-locking even if caller passes rowBusy=false while isUpdating=true and updateAvailable flipped mid-flight.
    expect(
      getCliUpdateButtonState({
        toolId: "codex",
        setup: upToDateCodex,
        isUpdating: true,
        rowBusy: false,
      }),
    ).toEqual({
      visible: true,
      disabled: true,
      isPrimary: true,
    });
  });

  it("handles Antigravity ready, busy, updating, and missing states without forcing primary style", () => {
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
    });

    expect(
      getCliUpdateButtonState({
        toolId: "antigravity",
        setup: readyAgy,
        isUpdating: true,
        rowBusy: false,
      }),
    ).toEqual({
      visible: true,
      disabled: true,
      isPrimary: false,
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
    });
  });
});

describe("executeCliToolUpdate", () => {
  it("blocks up-to-date and undetected Codex updates before IPC", async () => {
    const upToDate = createRunnerDeps({
      setup: makeCliSetup({ detected: true, updateAvailable: false }),
    });
    expect(await executeCliToolUpdate(upToDate.params)).toBe(false);
    expect(upToDate.invokeUpdate).not.toHaveBeenCalled();
    expect(upToDate.onSetUpdating).not.toHaveBeenCalled();
    expect(upToDate.onClearError).not.toHaveBeenCalled();

    const undetected = createRunnerDeps({
      setup: makeCliSetup({ detected: false, updateAvailable: true }),
    });
    expect(await executeCliToolUpdate(undetected.params)).toBe(false);
    expect(undetected.invokeUpdate).not.toHaveBeenCalled();
    expect(undetected.onSetUpdating).not.toHaveBeenCalled();
  });

  it("blocks when busyTools, redetecting, or re-entrant updatingTools is active", async () => {
    const busyDeps = createRunnerDeps();
    busyDeps.busyTools.add("codex");
    expect(await executeCliToolUpdate(busyDeps.params)).toBe(false);
    expect(busyDeps.invokeUpdate).not.toHaveBeenCalled();

    const redetectDeps = createRunnerDeps({ redetecting: true });
    expect(await executeCliToolUpdate(redetectDeps.params)).toBe(false);
    expect(redetectDeps.invokeUpdate).not.toHaveBeenCalled();

    const reentrantDeps = createRunnerDeps();
    let nestedResult: boolean | undefined;
    reentrantDeps.invokeUpdate.mockImplementation(async () => {
      nestedResult = await executeCliToolUpdate(reentrantDeps.params);
      return {
        snapshot: makeSnapshot(),
        toolId: "codex",
        previousVersion: "0.175.0",
        currentVersion: "0.178.0",
        updated: true,
        message: "Updated Codex CLI (0.178.0).",
      };
    });

    expect(await executeCliToolUpdate(reentrantDeps.params)).toBe(true);
    expect(nestedResult).toBe(false);
    expect(reentrantDeps.invokeUpdate).toHaveBeenCalledTimes(1);
    expect(reentrantDeps.onClearError).toHaveBeenCalledTimes(1);
  });

  it("commits snapshot, clears error, and releases updating state even when updateAvailable flips mid-flight", async () => {
    const updatedCodex = makeCliSetup({
      version: "codex-cli 0.178.0",
      latestVersion: "0.178.0",
      updateAvailable: false,
    });
    const nextSnap = makeSnapshot(updatedCodex);
    const deps = createRunnerDeps();
    const updateCalls: Array<{ toolId: string; updating: boolean }> = [];

    deps.params.onSetUpdating = (id, busy) => {
      if (busy) {
        deps.updatingTools.add(id);
      } else {
        deps.updatingTools.delete(id);
      }
      updateCalls.push({ toolId: id, updating: busy });
    };

    deps.invokeUpdate.mockImplementation(async (req) => {
      expect(req).toEqual({ toolId: "codex" });
      expect(deps.updatingTools.has("codex")).toBe(true);
      expect(deps.onClearError).toHaveBeenCalledTimes(1);
      deps.params.setup.updateAvailable = false;
      return {
        snapshot: nextSnap,
        toolId: "codex",
        previousVersion: "0.175.0",
        currentVersion: "0.178.0",
        updated: true,
        message: "Updated Codex CLI (0.178.0).",
      };
    });

    expect(await executeCliToolUpdate(deps.params)).toBe(true);
    expect(updateCalls).toEqual([
      { toolId: "codex", updating: true },
      { toolId: "codex", updating: false },
    ]);
    expect(deps.updatingTools.has("codex")).toBe(false);
    expect(deps.onCommitSnapshot).toHaveBeenCalledTimes(1);
    expect(deps.onCommitSnapshot).toHaveBeenCalledWith(nextSnap);
    expect(deps.onShowAlert).toHaveBeenCalledWith("Updated Codex CLI (0.178.0).", "success", false);
    expect(deps.onSetError).not.toHaveBeenCalled();
  });

  it("reports mapped error to inline state and persistent alert when mounted", async () => {
    const errPayload = { code: "ERR_CLI_MISSING" as const, message: "CLI missing" };
    const expectedMsg = mapErrorToMessage("settings_cli_update", errPayload);
    const deps = createRunnerDeps({
      toolId: "antigravity",
      setup: makeCliSetup({ toolId: "antigravity", detected: true, updateAvailable: false }),
      isMounted: () => true,
    });
    deps.invokeUpdate.mockRejectedValue(errPayload);

    expect(await executeCliToolUpdate(deps.params)).toBe(false);
    expect(deps.updatingTools.has("antigravity")).toBe(false);
    expect(deps.onClearError).toHaveBeenCalledTimes(1);
    expect(deps.onCommitSnapshot).not.toHaveBeenCalled();
    expect(deps.onSetError).toHaveBeenCalledTimes(1);
    expect(deps.onSetError).toHaveBeenCalledWith(expectedMsg);
    expect(deps.onShowAlert).toHaveBeenCalledTimes(1);
    expect(deps.onShowAlert).toHaveBeenCalledWith(expectedMsg, "error", true);
  });

  it("skips inline setError when unmounted while still raising alert and releasing updating lock", async () => {
    const errPayload = { code: "ERR_UPSTREAM" as const, message: "network timeout" };
    const expectedMsg = mapErrorToMessage("settings_cli_update", errPayload);
    const deps = createRunnerDeps({
      toolId: "antigravity",
      setup: makeCliSetup({ toolId: "antigravity", detected: true, updateAvailable: false }),
      isMounted: () => false,
    });
    deps.invokeUpdate.mockRejectedValue(errPayload);

    expect(await executeCliToolUpdate(deps.params)).toBe(false);
    expect(deps.updatingTools.has("antigravity")).toBe(false);
    expect(deps.onCommitSnapshot).not.toHaveBeenCalled();
    expect(deps.onSetError).not.toHaveBeenCalled();
    expect(deps.onShowAlert).toHaveBeenCalledTimes(1);
    expect(deps.onShowAlert).toHaveBeenCalledWith(expectedMsg, "error", true);
  });
});
