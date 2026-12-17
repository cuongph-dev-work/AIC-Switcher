import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppShell } from "../components/AppShell";
import type { AppSnapshot } from "../types";
import { SettingsScreen } from "./SettingsScreen";

function makeSnapshot(overrides?: Partial<AppSnapshot["toolSetups"]>): AppSnapshot {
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
      codex: {
        toolId: "codex",
        binaryPath: "C:\\tools\\codex.cmd",
        defaultConfigDir: "C:\\Users\\test\\.codex",
        detected: true,
        version: "codex-cli 0.175.0",
        source: "default",
        latestVersion: "0.178.0",
        updateAvailable: true,
        versionCheckedAt: "2026-12-16T16:00:00Z",
      },
      antigravity: {
        toolId: "antigravity",
        binaryPath: "C:\\tools\\agy.exe",
        defaultConfigDir: null,
        detected: true,
        version: "1.5.30",
        source: "default",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      },
      ...overrides,
    },
    orphanSummary: {
      count: 0,
      totalSizeBytes: 0,
      totalSizeLabel: "0 B",
    },
    warnings: [],
  };
}

const noop = () => {};

describe("CLI outdated detection & update UI", () => {
  it("shows settings update dot in AppShell only when an update is available", () => {
    const outdatedHtml = renderToStaticMarkup(
      <AppShell
        snapshot={makeSnapshot()}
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
    expect(outdatedHtml).toContain('data-testid="nav-settings-update-dot"');

    const upToDateHtml = renderToStaticMarkup(
      <AppShell
        snapshot={makeSnapshot({
          codex: {
            toolId: "codex",
            binaryPath: "C:\\tools\\codex.cmd",
            defaultConfigDir: "C:\\Users\\test\\.codex",
            detected: true,
            version: "codex-cli 0.178.0",
            source: "default",
            latestVersion: "0.178.0",
            updateAvailable: false,
            versionCheckedAt: "2026-12-16T16:00:00Z",
          },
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
    expect(upToDateHtml).not.toContain('data-testid="nav-settings-update-dot"');
  });

  it("renders Codex Update button only when detected and outdated while keeping Antigravity Update button", () => {
    const outdatedHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot()}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(outdatedHtml).toContain('data-testid="settings-codex-outdated-badge"');
    expect(outdatedHtml).toContain("Update v0.178.0");
    expect(outdatedHtml).toContain('data-testid="settings-update-codex-btn"');
    expect(outdatedHtml).toContain('class="btn btn--sm btn--primary" data-testid="settings-update-codex-btn"');
    expect(outdatedHtml).not.toMatch(/<button[^>]*data-testid="settings-update-codex-btn"[^>]*disabled/);
    expect(outdatedHtml).toContain('data-testid="settings-update-agy-btn"');
    expect(outdatedHtml).toContain('class="btn btn--sm" data-testid="settings-update-agy-btn"');
    expect(outdatedHtml).not.toMatch(/<button[^>]*data-testid="settings-update-agy-btn"[^>]*disabled/);
    expect(outdatedHtml).not.toContain('data-testid="settings-agy-outdated-badge"');

    const codexUpToDateHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot({
          codex: {
            toolId: "codex",
            binaryPath: "C:\\tools\\codex.cmd",
            defaultConfigDir: "C:\\Users\\test\\.codex",
            detected: true,
            version: "codex-cli 0.178.0",
            source: "default",
            latestVersion: "0.178.0",
            updateAvailable: false,
            versionCheckedAt: "2026-12-16T16:00:00Z",
          },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(codexUpToDateHtml).not.toContain('data-testid="settings-codex-outdated-badge"');
    expect(codexUpToDateHtml).not.toContain('data-testid="settings-update-codex-btn"');
    expect(codexUpToDateHtml).toContain('data-testid="settings-browse-codex-btn"');
    expect(codexUpToDateHtml).toContain('data-testid="settings-reset-codex-btn"');
    expect(codexUpToDateHtml).toContain('data-testid="settings-update-agy-btn"');

    const missingHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot({
          codex: {
            toolId: "codex",
            binaryPath: null,
            defaultConfigDir: null,
            detected: false,
            version: null,
            source: "default",
            latestVersion: "0.178.0",
            updateAvailable: true,
            versionCheckedAt: null,
          },
          antigravity: {
            toolId: "antigravity",
            binaryPath: null,
            defaultConfigDir: null,
            detected: false,
            version: null,
            source: "default",
            latestVersion: null,
            updateAvailable: false,
            versionCheckedAt: null,
          },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(missingHtml).not.toContain('data-testid="settings-codex-outdated-badge"');
    expect(missingHtml).not.toContain('data-testid="settings-update-codex-btn"');
    expect(missingHtml).toContain('data-testid="settings-browse-codex-btn"');
    expect(missingHtml).toContain('data-testid="settings-reset-codex-btn"');
    expect(missingHtml).toContain('data-testid="settings-update-agy-btn"');
    expect(missingHtml).toMatch(/<button[^>]*data-testid="settings-update-agy-btn"[^>]*disabled/);

    const codexMissingUpToDateHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot({
          codex: {
            toolId: "codex",
            binaryPath: null,
            defaultConfigDir: null,
            detected: false,
            version: null,
            source: "default",
            latestVersion: null,
            updateAvailable: false,
            versionCheckedAt: null,
          },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(codexMissingUpToDateHtml).not.toContain('data-testid="settings-codex-outdated-badge"');
    expect(codexMissingUpToDateHtml).not.toContain('data-testid="settings-update-codex-btn"');
  });
});
