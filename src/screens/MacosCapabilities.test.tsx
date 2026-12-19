import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { AppShell } from "../components/AppShell";
import { AddCodexModal, RotateKeyModal } from "../components/CodexModals";
import { api } from "../tauri";
import type { AppSnapshot, PlatformCapabilities } from "../types";
import { mapErrorToMessage } from "../utils/messages";
import { formatDiagnosticCodeGuidance } from "../utils/opsFormat";
import {
  AntigravityScreen,
  getNextAgyManualRefreshSeq,
  shouldTriggerManualStatusRefresh,
} from "./AntigravityScreen";
import { SettingsScreen } from "./SettingsScreen";
import { TrayPopover } from "./TrayPopover";

function makePlatformCapabilities(
  overrides: Partial<PlatformCapabilities> = {},
): PlatformCapabilities {
  return {
    os: "macos",
    arch: "arm64",
    supportsCodex: true,
    supportsAgyLogin: true,
    supportsAgySwitch: false,
    supportsLaunchAtLogin: true,
    supportsNotifications: true,
    supportsCliUpdate: { codex: false, agy: false },
    usesNativeWindowControls: true,
    ...overrides,
  };
}

function makeMacSnapshot(
  capOverrides: Partial<PlatformCapabilities> = {},
): AppSnapshot {
  return {
    codexAccounts: [
      {
        id: "cdx_1",
        name: "Codex Mac Slot",
        email: "mac@example.com",
        plan: "Plus",
        isDefault: false,
        order: 1,
        state: "active",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: { enabled: false, remainingThreshold: 20, locked: false },
        quota: null,
        lastUsedAt: null,
      },
    ],
    antigravityAccounts: [
      {
        id: "agy_win_legacy",
        email: "legacy@example.com",
        name: "Legacy AGY",
        initials: "LA",
        plan: "Pro",
        state: "active",
        quota: null,
        lastUsedAt: null,
      },
    ],
    activeAntigravityAccountId: "agy_win_legacy",
    enabledPoolCount: 1,
    totalCodexCount: 1,
    proxyConfig: {
      allowLan: false,
      bindHost: "127.0.0.1",
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "abcd",
      extraKeys: [],
    },
    proxyStatus: {
      state: "running",
      baseUrl: "http://127.0.0.1:8783/v1",
      lanBaseUrls: [],
      servingAccountId: "cdx_1",
      servingAccountName: "Codex Mac Slot",
      error: null,
    },
    settings: {
      autoStartProxy: true,
      autoRefreshCodexOauth: true,
      launchOnStartup: false,
      minimizeToTrayOnClose: true,
    },
    toolSetups: {
      codex: {
        toolId: "codex",
        binaryPath: "/opt/homebrew/bin/codex",
        defaultConfigDir: "/Users/dev/.codex",
        detected: true,
        version: "codex-cli 0.154.0",
        source: "default",
        latestVersion: "0.178.0",
        updateAvailable: true,
        versionCheckedAt: "2026-12-17T12:00:00Z",
      },
      antigravity: {
        toolId: "antigravity",
        binaryPath: "/Users/dev/.local/bin/agy",
        defaultConfigDir: null,
        detected: true,
        version: "1.5.30",
        source: "default",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      },
    },
    orphanSummary: {
      count: 0,
      totalSizeBytes: 0,
      totalSizeLabel: "0 B",
    },
    warnings: [],
    platformCapabilities: makePlatformCapabilities(capOverrides),
  };
}

const noop = () => {};

describe("macOS platform capabilities UI & IPC contract", () => {
  it("hides Windows titlebar buttons and adapts sidebar labels on macOS AppShell", () => {
    const macHtml = renderToStaticMarkup(
      <AppShell
        snapshot={makeMacSnapshot()}
        activeTab="codex"
        onSelectTab={noop}
        onWindowControl={noop}
        activeAlert={null}
        onDismissActiveAlert={noop}
        visibleWarnings={[]}
        onDismissWarning={noop}
      >
        <div />
      </AppShell>,
    );
    expect(macHtml).not.toContain('data-testid="win-minimize-btn"');
    expect(macHtml).not.toContain('data-testid="win-maximize-btn"');
    expect(macHtml).not.toContain('data-testid="win-close-btn"');
    expect(macHtml).not.toContain('data-testid="win-hide-tray-btn"');
    expect(macHtml).toContain("CLI &amp; macOS");
    expect(macHtml).toContain("Manual mode");

    const winHtml = renderToStaticMarkup(
      <AppShell
        snapshot={makeMacSnapshot({
          os: "windows",
          arch: "x64",
          supportsAgySwitch: true,
          usesNativeWindowControls: false,
        })}
        activeTab="codex"
        onSelectTab={noop}
        onWindowControl={noop}
        activeAlert={null}
        onDismissActiveAlert={noop}
        visibleWarnings={[]}
        onDismissWarning={noop}
      >
        <div />
      </AppShell>,
    );
    expect(winHtml).toContain('data-testid="win-close-btn"');
    expect(winHtml).toContain("CLI &amp; Windows");
  });

  it("renders manual-mode Antigravity screen without swap, saved sessions, or DPAPI copy", () => {
    const html = renderToStaticMarkup(
      <AntigravityScreen
        snapshot={makeMacSnapshot()}
        isLoading={false}
        focusedAccountId={null}
        onClearFocusAccount={noop}
        loginWatch={null}
        setLoginWatch={noop}
        onCommitSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(html).toContain('data-testid="agy-manual-mode-card"');
    expect(html).toContain('data-testid="agy-manual-refresh-btn"');
    expect(html).toContain('data-testid="agy-manual-signin-btn"');
    expect(html).toContain("/Users/dev/.local/bin/agy");
    expect(html).not.toContain("Saved accounts");
    expect(html).not.toContain("Windows Credential Manager");
    expect(html).not.toContain("DPAPI");
    expect(html).not.toContain('data-testid="agy-refresh-btn"');
  });

  it("adapts SettingsScreen labels and hides unsupported in-app CLI updaters on macOS", () => {
    const nonNpmHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeMacSnapshot({
          supportsCliUpdate: { codex: false, agy: false },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(nonNpmHtml).toContain("macOS &amp; storage");
    expect(nonNpmHtml).toContain("Launch at Login");
    expect(nonNpmHtml).toContain("Minimize to menu bar on close");
    expect(nonNpmHtml).toContain("brew upgrade codex");
    expect(nonNpmHtml).toContain('data-testid="settings-enable-notifications-btn"');
    expect(nonNpmHtml).not.toContain('data-testid="settings-update-codex-btn"');
    expect(nonNpmHtml).not.toContain('data-testid="settings-update-agy-btn"');

    const npmCodexHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeMacSnapshot({
          supportsCliUpdate: { codex: true, agy: false },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(npmCodexHtml).toContain('data-testid="settings-update-codex-btn"');
    expect(npmCodexHtml).not.toContain('data-testid="settings-update-agy-btn"');
  });

  it("renders macOS symlink and Apple Keychain copy in Codex modals and hides AGY swap in TrayPopover", () => {
    const addHtml = renderToStaticMarkup(
      <AddCodexModal
        initialMode="new_profile"
        initialName="Mac Profile"
        hasDefaultAccount={false}
        platformOs="macos"
        submitting={false}
        serverError={null}
        onSubmit={async () => {}}
        onClose={noop}
      />,
    );
    expect(addHtml).toContain("Separate CODEX_HOME + symlinks");
    expect(addHtml).not.toContain("junctions");

    const rotateHtml = renderToStaticMarkup(
      <RotateKeyModal
        platformOs="macos"
        submitting={false}
        serverError={null}
        onConfirm={async () => {}}
        onClose={noop}
      />,
    );
    expect(rotateHtml).toContain("Apple Keychain");
    expect(rotateHtml).not.toContain("DPAPI");

    const macTrayHtml = renderToStaticMarkup(
      <TrayPopover initialSnapshot={makeMacSnapshot()} />,
    );
    expect(macTrayHtml).toContain("Codex Mac Slot");
    expect(macTrayHtml).not.toContain("tray-agy-row-");
    expect(macTrayHtml).not.toContain("Click to swap");

    const winTrayHtml = renderToStaticMarkup(
      <TrayPopover
        initialSnapshot={makeMacSnapshot({
          os: "windows",
          supportsAgySwitch: true,
          usesNativeWindowControls: false,
        })}
      />,
    );
    expect(winTrayHtml).toContain('data-testid="tray-agy-row-agy_win_legacy"');
  });

  it("maps UNSUPPORTED_PLATFORM, macOS Keychain errors, and getAntigravityLoginStatus cleanly", async () => {
    expect(
      mapErrorToMessage("agy_swap", {
        code: "UNSUPPORTED_PLATFORM",
        message: "Antigravity automatic account switching is not supported on macOS.",
      }),
    ).toContain("not supported on macOS");

    expect(
      mapErrorToMessage(
        "proxy_toggle",
        {
          code: "ERR_CREDENTIAL_STORE",
          message: "Apple Keychain is locked",
        },
        { platformOs: "macos" },
      ),
    ).toContain("Apple Keychain");

    expect(
      formatDiagnosticCodeGuidance("models", "fail", "unauthorized", "macos"),
    ).toContain("Apple Keychain");

    const spy = vi.spyOn(api, "getAntigravityLoginStatus");
    const status = await api.getAntigravityLoginStatus();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(status).toEqual({
      installed: true,
      version: expect.any(String),
      loggedIn: true,
      email: expect.any(String),
      message: null,
    });
    spy.mockRestore();
  });

  it("hides AppShell settings update dot when macOS disables in-app updates, ignores cancelled agy login auto-refresh, and avoids Homebrew hint for node_modules path", () => {
    const macUpdateAvailSnap = makeMacSnapshot({ supportsCliUpdate: { codex: false, agy: false } });
    macUpdateAvailSnap.toolSetups.codex.updateAvailable = true;
    macUpdateAvailSnap.toolSetups.codex.latestVersion = "0.199.0";
    const shellHtml = renderToStaticMarkup(
      <AppShell
        snapshot={macUpdateAvailSnap}
        activeTab="codex"
        onSelectTab={noop}
        onWindowControl={noop}
        activeAlert={null}
        onDismissActiveAlert={noop}
        visibleWarnings={[]}
        onDismissWarning={noop}
      >
        <div />
      </AppShell>,
    );
    expect(shellHtml).not.toContain('data-testid="nav-settings-update-dot"');

    // Only successful matching login increments the manual refresh trigger.
    expect(getNextAgyManualRefreshSeq(0, true, "cancelled")).toBe(0);
    expect(getNextAgyManualRefreshSeq(0, true, "error")).toBe(0);
    expect(getNextAgyManualRefreshSeq(0, false, "success")).toBe(0);
    expect(getNextAgyManualRefreshSeq(0, true, "success")).toBe(1);
    expect(shouldTriggerManualStatusRefresh(false, 0, false)).toBe(false);
    expect(shouldTriggerManualStatusRefresh(false, 1, true)).toBe(false);
    expect(shouldTriggerManualStatusRefresh(false, 1, false)).toBe(true);
    // After consuming seq back to 0 on trigger, remount must not re-fire status check.
    expect(shouldTriggerManualStatusRefresh(false, 0, false)).toBe(false);

    // Unauthorized main-window state disables manual refresh button in AntigravityScreen.
    const lockedAgyHtml = renderToStaticMarkup(
      <AntigravityScreen
        snapshot={makeMacSnapshot()}
        isLoading={false}
        focusedAccountId={null}
        onClearFocusAccount={noop}
        loginWatch={null}
        setLoginWatch={noop}
        opsUnauthorized={true}
        onCommitSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(lockedAgyHtml).toContain('data-testid="agy-manual-refresh-btn" disabled=""');

    // node_modules under /opt/homebrew without npm binary must not show brew upgrade codex hint.
    const nodeModSnap = makeMacSnapshot({ supportsCliUpdate: { codex: false, agy: false } });
    nodeModSnap.toolSetups.codex.binaryPath =
      "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js";
    const settingsHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={nodeModSnap}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
        onOpenDiagnostics={noop}
      />,
    );
    expect(settingsHtml).not.toContain("brew upgrade codex");
  });
});
