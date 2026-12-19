import { createRef } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CodexScreen } from "../screens/CodexScreen";
import type { AppSnapshot, CodexAccount, ProxyConfig, ProxyStatus } from "../types";
import { CodexQueueRow } from "./CodexQueueRow";

function makeAccount(overrides: Partial<CodexAccount> = {}): CodexAccount {
  return {
    id: "cdx_1",
    name: "Machine Default",
    email: "cuong.work@company.vn",
    plan: "Plus",
    isDefault: true,
    order: 1,
    state: "active",
    runtimeState: "available",
    cooldownUntil: null,
    poolEnabled: true,
    weeklyLock: null,
    quota: {
      fiveHour: {
        label: "5-hour left",
        remainingPct: 68.4,
        resetAt: "2026-12-17T10:30:00Z",
      },
      weekly: {
        label: "Weekly left",
        remainingPct: 54.2,
        resetAt: "2026-12-21T11:00:00Z",
      },
      antigravityBuckets: null,
      plan: "Plus",
      resetCreditsAvailable: null,
      primeAvailable: false,
      rateLimitedUntil: null,
      updatedAt: "2026-12-17T08:00:00Z",
      error: null,
    },
    lastUsedAt: "2026-12-17T08:00:00Z",
    ...overrides,
  };
}

function renderRow(
  account: CodexAccount,
  options?: { failoverRemainingPct?: 10 | 5 | 0; proxyState?: "running" | "stopped" },
): string {
  const proxyConfig: ProxyConfig = {
    bindHost: "127.0.0.1",
    allowLan: false,
    port: 8783,
    maxBodyBytes: 67_108_864,
    failoverRemainingPct: options?.failoverRemainingPct ?? 5,
    keyPrefix: "aisw_",
    keyLast4: "9c12",
    extraKeys: [],
  };
  const proxyStatus: ProxyStatus = {
    state: options?.proxyState ?? "running",
    baseUrl: "http://127.0.0.1:8783/v1",
    lanBaseUrls: [],
    servingAccountId: "cdx_1",
    servingAccountName: "Machine Default",
    error: null,
  };
  const menuContainerRef = createRef<HTMLDivElement>();
  const noop = () => undefined;

  return renderToStaticMarkup(
    <CodexQueueRow
      account={account}
      index={0}
      totalCount={2}
      proxyConfig={proxyConfig}
      proxyStatus={proxyStatus}
      nowMs={Date.parse("2026-12-17T08:00:00Z")}
      primingAccountId={null}
      startingLogin={false}
      reordering={false}
      togglingPool={false}
      isMenuOpen={false}
      isDragOver={false}
      menuContainerRef={menuContainerRef}
      registerMenuButton={() => () => undefined}
      onMoveByDelta={noop}
      onReorderKeyDown={noop}
      onDragStart={noop}
      onDragEnd={noop}
      onDragOver={noop}
      onDragLeave={noop}
      onDrop={noop}
      onRelogin={noop}
      onPrimeNow={noop}
      onPoolToggle={noop}
      onToggleMenu={noop}
      onOpenWeeklyLock={noop}
      onOpenRename={noop}
      onRefreshSingle={noop}
      onOpenDelete={noop}
    />,
  );
}

describe("CodexQueueRow Option 01B stacked quota & email", () => {
  it("renders per-account email when present and omits the email line when null", () => {
    const withEmail = renderRow(makeAccount({ email: "cuong.work@company.vn" }));
    expect(withEmail).toContain('data-testid="codex-row-cdx_1-email"');
    expect(withEmail).toContain('title="cuong.work@company.vn"');
    expect(withEmail).toContain("cuong.work@company.vn");

    const withoutEmail = renderRow(makeAccount({ email: null }));
    expect(withoutEmail).not.toContain('data-testid="codex-row-cdx_1-email"');
  });

  it("renders stacked 5h and 7d quota bars with failover marker ONLY on 5h when threshold > 0", () => {
    const html = renderRow(makeAccount(), { failoverRemainingPct: 10 });
    expect(html).toContain('data-testid="codex-row-cdx_1-quota"');
    expect(html).toContain('data-testid="codex-row-cdx_1-quota-5h"');
    expect(html).toContain('data-testid="codex-row-cdx_1-quota-7d"');
    expect(html).toContain("68%");
    expect(html).toContain("2h 30m");
    expect(html).toContain("54%");
    expect(html).toContain("4d 3h");
    expect(html).toContain('data-testid="codex-row-cdx_1-failover-marker"');
    expect(html).toContain("left:10%");

    // 7d container must never include the failover marker
    const sevenDayStart = html.indexOf('data-testid="codex-row-cdx_1-quota-7d"');
    expect(sevenDayStart).toBeGreaterThan(-1);
    expect(html.slice(sevenDayStart)).not.toContain("failover-marker");

    // When threshold is 0%, marker is hidden everywhere
    const noMarkerHtml = renderRow(makeAccount(), { failoverRemainingPct: 0 });
    expect(noMarkerHtml).not.toContain("failover-marker");
  });

  it("displays ~ cached prefix, tooltips, Idle for 100% 5h without resetAt, and semantic fills", () => {
    const html = renderRow(
      makeAccount({
        id: "cdx_locked",
        weeklyLock: { enabled: true, remainingThreshold: 20, locked: true },
        quota: {
          fiveHour: { label: "5-hour left", remainingPct: 100, resetAt: null },
          weekly: { label: "Weekly left", remainingPct: 18, resetAt: null },
          antigravityBuckets: null,
          plan: "Pro",
          resetCreditsAvailable: null,
          primeAvailable: true,
          rateLimitedUntil: null,
          updatedAt: null,
          error: "HTTP 502 Bearer secret_tok",
        },
      }),
    );

    expect(html).toContain("~100%");
    expect(html).toContain("Idle");
    expect(html).toContain("~18%");
    expect(html).toContain("100.0% remaining · Cached (HTTP 502 Bearer [REDACTED])");
    // Weekly lock greys out 5h (#9AA3B0) and turns low 7d amber (#C2610C)
    expect(html).toContain("background-color:#9AA3B0");
    expect(html).toContain("background-color:#C2610C");
  });

  it("renders 5-column CodexScreen queue header without old 2-column quota headers", () => {

    const snapshot: AppSnapshot = {
      codexAccounts: [makeAccount()],
      antigravityAccounts: [],
      activeAntigravityAccountId: null,
      enabledPoolCount: 1,
      totalCodexCount: 1,
      proxyConfig: {
        bindHost: "127.0.0.1",
        allowLan: false,
        port: 8783,
        maxBodyBytes: 67_108_864,
        failoverRemainingPct: 5,
        keyPrefix: "aisw_",
        keyLast4: "9c12",
        extraKeys: [],
      },
      proxyStatus: {
        state: "running",
        baseUrl: "http://127.0.0.1:8783/v1",
        lanBaseUrls: [],
        servingAccountId: "cdx_1",
        servingAccountName: "Machine Default",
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
          binaryPath: null,
          defaultConfigDir: null,
          detected: true,
          version: "0.178.0",
          source: "default",
          latestVersion: null,
          updateAvailable: false,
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
      },
      orphanSummary: { count: 0, totalSizeBytes: 0, totalSizeLabel: "0 B" },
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

    const html = renderToStaticMarkup(
      <CodexScreen
        snapshot={snapshot}
        isLoading={false}
        primingAccountId={null}
        setPrimingAccountId={() => undefined}
        loginWatch={null}
        setLoginWatch={() => undefined}
        onCommitSnapshot={() => undefined}
        onPatchSnapshot={() => undefined}
        onShowAlert={() => undefined}
      />,
    );
    expect(html).toContain("<span>Quota · 5h / 7d</span>");
    expect(html).not.toContain("<span>5-hour left</span>");
    expect(html).not.toContain("<span>Weekly left</span>");
    expect(html).toContain("cuong.work@company.vn");
  });
});
