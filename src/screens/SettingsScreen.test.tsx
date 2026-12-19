import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppShell } from "../components/AppShell";
import type { AppSnapshot, ProxyConfig, ProxyStatus } from "../types";
import { SettingsScreen } from "./SettingsScreen";

function makeSnapshot(
  overrides?: Partial<AppSnapshot["toolSetups"]>,
  proxyOverrides?: {
    proxyConfig?: Partial<ProxyConfig>;
    proxyStatus?: Partial<ProxyStatus>;
  },
): AppSnapshot {
  return {
    codexAccounts: [],
    antigravityAccounts: [],
    activeAntigravityAccountId: null,
    enabledPoolCount: 0,
    totalCodexCount: 0,
    proxyConfig: {
      bindHost: proxyOverrides?.proxyConfig?.allowLan ? "0.0.0.0" : "127.0.0.1",
      allowLan: false,
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "abcd",
      extraKeys: [],
      ...proxyOverrides?.proxyConfig,
    },
    proxyStatus: {
      state: "stopped",
      baseUrl: "http://127.0.0.1:8783/v1",
      lanBaseUrls: [],
      servingAccountId: null,
      servingAccountName: null,
      error: null,
      ...proxyOverrides?.proxyStatus,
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

const noop = () => {};

function extractButtonTag(html: string, testId: string): string {
  const escaped = testId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = html.match(new RegExp(`<button\\b[^>]*data-testid="${escaped}"[^>]*>`));
  expect(match, `Expected button with data-testid="${testId}" to be rendered`).not.toBeNull();
  return match![0];
}

describe("CLI outdated detection & update UI", () => {
  it("shows settings update dot in AppShell only when Codex or Antigravity update is available", () => {
    const outdatedCodexHtml = renderToStaticMarkup(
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
    expect(outdatedCodexHtml).toContain('data-testid="nav-settings-update-dot"');

    const outdatedAgyHtml = renderToStaticMarkup(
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
          antigravity: {
            toolId: "antigravity",
            binaryPath: "C:\\tools\\agy.exe",
            defaultConfigDir: null,
            detected: true,
            version: "1.5.30",
            source: "default",
            latestVersion: "1.6.0",
            updateAvailable: true,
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
    expect(outdatedAgyHtml).toContain('data-testid="nav-settings-update-dot"');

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

  it("renders Codex Update button with primary style when detected and outdated while keeping Antigravity Update button", () => {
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
    const codexUpdateTag = extractButtonTag(outdatedHtml, "settings-update-codex-btn");
    expect(codexUpdateTag).toMatch(/\bbtn--primary\b/);
    expect(codexUpdateTag).not.toMatch(/\bdisabled\b/);

    const agyUpdateTag = extractButtonTag(outdatedHtml, "settings-update-agy-btn");
    expect(agyUpdateTag).not.toMatch(/\bbtn--primary\b/);
    expect(agyUpdateTag).not.toMatch(/\bdisabled\b/);
    expect(outdatedHtml).not.toContain('data-testid="settings-agy-outdated-badge"');
  });

  it("hides Codex Update button when already up-to-date while preserving Browse, Auto, and Antigravity Update", () => {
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
    const agyUpdateTag = extractButtonTag(codexUpToDateHtml, "settings-update-agy-btn");
    expect(agyUpdateTag).not.toMatch(/\bdisabled\b/);
  });

  it("hides undetected Codex Update button even with stale updateAvailable and disables undetected Antigravity Update", () => {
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
    const agyUpdateTag = extractButtonTag(missingHtml, "settings-update-agy-btn");
    expect(agyUpdateTag).toMatch(/\bdisabled\b/);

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

  it("renders Allow LAN toggle, warning banner, and LAN URL copy controls cleanly", () => {
    const offHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot()}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    const offSwitch = extractButtonTag(offHtml, "settings-allow-lan-toggle");
    expect(offSwitch).toContain('role="switch"');
    expect(offSwitch).toContain('aria-checked="false"');
    expect(offHtml).not.toContain('data-testid="settings-lan-warning-banner"');
    expect(offHtml).not.toContain('data-testid="settings-lan-urls"');
    expect(offHtml).not.toContain('data-testid="settings-lan-urls-empty"');

    const onWithUrlsHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot(undefined, {
          proxyConfig: { allowLan: true, port: 8899 },
          proxyStatus: {
            state: "running",
            baseUrl: "http://127.0.0.1:8899/v1",
            lanBaseUrls: [
              "http://192.168.1.44:8899/v1",
              "http://10.0.0.12:8899/v1",
            ],
          },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    const onSwitch = extractButtonTag(onWithUrlsHtml, "settings-allow-lan-toggle");
    expect(onSwitch).toContain('aria-checked="true"');
    expect(onWithUrlsHtml).toContain('data-testid="settings-lan-warning-banner"');
    expect(onWithUrlsHtml).toContain("HTTP không mã hóa trên mạng nội bộ");
    expect(onWithUrlsHtml).toContain("8899");
    expect(onWithUrlsHtml).toContain('data-testid="settings-lan-urls"');
    expect(onWithUrlsHtml).toContain('data-testid="settings-lan-url-copy-0-btn"');
    expect(onWithUrlsHtml).toContain(
      'aria-label="Copy LAN endpoint http://192.168.1.44:8899/v1"',
    );
    expect(onWithUrlsHtml).toContain('data-testid="settings-lan-url-copy-1-btn"');
    expect(onWithUrlsHtml).not.toContain('data-testid="settings-lan-urls-empty"');

    const onEmptyUrlsHtml = renderToStaticMarkup(
      <SettingsScreen
        snapshot={makeSnapshot(undefined, {
          proxyConfig: { allowLan: true },
          proxyStatus: { lanBaseUrls: [] },
        })}
        onCommitSnapshot={noop}
        onPatchSnapshot={noop}
        onShowAlert={noop}
      />,
    );
    expect(onEmptyUrlsHtml).toContain('data-testid="settings-lan-warning-banner"');
    expect(onEmptyUrlsHtml).toContain('data-testid="settings-lan-urls-empty"');
    expect(onEmptyUrlsHtml).not.toContain('data-testid="settings-lan-urls"');
  });

  it("deduplicates AppShell activeAlert against visibleWarnings and numbers secondary warning banners", () => {
    const html = renderToStaticMarkup(
      <AppShell
        snapshot={makeSnapshot()}
        activeTab="codex"
        onSelectTab={noop}
        onWindowControl={noop}
        activeAlert={{
          id: "alert-1",
          kind: "error",
          message: "Cảnh báo A",
          persistent: true,
        }}
        onDismissActiveAlert={noop}
        visibleWarnings={["Cảnh báo A", "Cảnh báo B", "Cảnh báo C"]}
        onDismissWarning={noop}
      >
        <div />
      </AppShell>,
    );

    expect(html.match(/Cảnh báo A/g)).toHaveLength(1);
    expect(html).toContain('data-testid="global-alert-banner"');
    expect(html).toContain('data-testid="global-warning-banner-0"');
    expect(html).toContain('data-testid="global-warning-close-0-btn"');
    expect(html).toContain('data-testid="global-warning-banner-1"');
    expect(html).toContain('data-testid="global-warning-close-1-btn"');
    expect(html).toContain('aria-label="Dismiss startup warning"');
  });
});
