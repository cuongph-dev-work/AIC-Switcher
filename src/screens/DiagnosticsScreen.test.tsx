import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { AskAiBox } from "../components/AskAiBox";
import {
  AddCodexModal,
  CodexLoginWatchModal,
  CodexRenameModal,
  WeeklyLockModal,
} from "../components/CodexModals";
import type { AssistanceKind, CodexAccount, DiagnosticReport } from "../types";
import { copyPreviewWithFallback } from "../utils/mainWindowPlugins";
import { runAskAiPreview } from "../utils/opsControllers";
import { DiagnosticsScreen, executeDiagnosticsRun } from "./DiagnosticsScreen";

function makeAccount(): CodexAccount {
  return {
    id: "cdx_1",
    name: "Work Slot",
    email: "work@example.com",
    plan: "Plus",
    isDefault: false,
    order: 1,
    state: "idle",
    runtimeState: "available",
    cooldownUntil: null,
    poolEnabled: true,
    weeklyLock: { enabled: false, remainingThreshold: 20, locked: false },
    quota: null,
    lastUsedAt: null,
  };
}

function makeSampleReport(): DiagnosticReport {
  return {
    checkedAt: "2026-12-17T08:00:00Z",
    steps: [
      { key: "cli", status: "pass", code: null, at: "2026-12-17T08:00:00Z" },
      { key: "profile", status: "pass", code: null, at: "2026-12-17T08:00:00Z" },
      { key: "proxy", status: "fail", code: "stopped", at: "2026-12-17T08:00:00Z" },
      { key: "models", status: "skipped", code: "stopped", at: "2026-12-17T08:00:00Z" },
      { key: "client", status: "manual", code: null, at: "2026-12-17T08:00:00Z" },
    ],
  };
}

describe("DiagnosticsScreen & AskAiBox (UI-WIN-06)", () => {
  it("renders all 5 diagnostic steps and requires manual verification for client step", () => {
    const html = renderToStaticMarkup(
      <DiagnosticsScreen
        accounts={[]}
        initialReport={makeSampleReport()}
        onClose={() => undefined}
      />,
    );
    expect(html).toContain('data-testid="diagnostics-panel"');
    expect(html).toContain('data-testid="diagnostics-run"');
    expect(html).toContain('data-testid="diagnostics-step-cli"');
    expect(html).toContain('data-testid="diagnostics-step-profile"');
    expect(html).toContain('data-testid="diagnostics-step-proxy"');
    expect(html).toContain('data-testid="diagnostics-step-models"');
    expect(html).toContain('data-testid="diagnostics-step-client"');
    expect(html).toContain("Cần kiểm tra tay");
    expect(html).toContain("không tự nhận client đã kết nối");
  });

  it("renders preview-then-copy Ask AI templates cleanly across all 6 kinds", () => {
    const kinds: AssistanceKind[] = [
      "install",
      "import",
      "provider",
      "synara",
      "troubleshoot",
      "report",
    ];
    for (const kind of kinds) {
      const html = renderToStaticMarkup(
        <AskAiBox
          kind={kind}
          initialPreview={{
            text: `Preview [${kind}] http://127.0.0.1:8783/v1 <PROXY_API_KEY>`,
            generatedAt: "2026-12-17T08:00:00Z",
          }}
        />,
      );
      expect(html).toContain('data-testid="ask-preview"');
      expect(html).toContain('data-testid="ask-copy"');
      expect(html).toContain('data-testid="ask-preview-text"');
      expect(html).toContain(`Preview [${kind}]`);
      expect(html).not.toContain("aisw_");
    }
  });

  it("places AskAiBox only in allowed modals (AddCodexModal, LoginWatch error) and not in WeeklyLockModal/CodexRenameModal", () => {
    const acc = makeAccount();
    const noopAsync = async () => undefined;
    const noop = () => undefined;

    const addHtml = renderToStaticMarkup(
      <AddCodexModal
        initialMode="new_profile"
        initialName="Test"
        hasDefaultAccount={false}
        submitting={false}
        serverError={null}
        onSubmit={noopAsync}
        onClose={noop}
      />,
    );
    expect(addHtml).toContain('data-testid="ask-ai-box"');

    const errorWatchHtml = renderToStaticMarkup(
      <CodexLoginWatchModal
        watchState={{
          status: "error",
          pendingId: "p1",
          mode: "relogin",
          accountId: "cdx_1",
          errorMessage: "failed",
        }}
        busy={false}
        onCancelPending={noopAsync}
        onRetry={noopAsync}
        onCloseError={noop}
      />,
    );
    expect(errorWatchHtml).toContain('data-testid="ask-ai-box"');

    const weeklyHtml = renderToStaticMarkup(
      <WeeklyLockModal
        account={acc}
        submitting={false}
        serverError={null}
        onSave={noopAsync}
        onClose={noop}
      />,
    );
    expect(weeklyHtml).not.toContain('data-testid="ask-ai-box"');

    const renameHtml = renderToStaticMarkup(
      <CodexRenameModal
        account={acc}
        submitting={false}
        serverError={null}
        onSave={noopAsync}
        onClose={noop}
      />,
    );
    expect(renameHtml).not.toContain('data-testid="ask-ai-box"');
  });

  it("preserves selectable preview fallback and invalidates in-flight Ask AI sequence on kind switch", async () => {
    const failed = await copyPreviewWithFallback("safe preview text", async () => {
      throw new Error("Clipboard permission denied");
    });
    expect(failed.copied).toBe(false);
    expect(failed.errorMessage).toContain("clipboard");
    expect(failed.errorMessage).toContain("thủ công");

    const ok = await copyPreviewWithFallback("safe preview text", async () => undefined);
    expect(ok).toEqual({ copied: true, errorMessage: null });

    let activeSeq = 1;
    const staleResult = await runAskAiPreview({
      kind: "install",
      accountId: null,
      seq: 1,
      getCurrentSeq: () => activeSeq,
      prepareAssistance: async () => {
        // User switches kind while request 1 is in flight
        activeSeq = 2;
        return { text: "old kind text", generatedAt: "2026-12-17T08:00:00Z" };
      },
    });
    expect(staleResult).toEqual({ status: "stale" });

    const freshResult = await runAskAiPreview({
      kind: "provider",
      accountId: null,
      seq: 2,
      getCurrentSeq: () => activeSeq,
      prepareAssistance: async () => ({
        text: "fresh provider text",
        generatedAt: "2026-12-17T08:00:05Z",
      }),
    });
    expect(freshResult).toEqual({
      status: "ok",
      preview: { text: "fresh provider text", generatedAt: "2026-12-17T08:00:05Z" },
    });
  });

  it("renders fail-closed without initial preview or diagnostic steps when opsUnauthorized is true", () => {
    const askHtml = renderToStaticMarkup(
      <AskAiBox
        kind="report"
        opsUnauthorized={true}
        initialPreview={{
          text: "Sensitive preview that must stay hidden",
          generatedAt: "2026-12-17T08:00:00Z",
        }}
      />,
    );
    expect(askHtml).not.toContain("Sensitive preview");
    expect(askHtml).not.toContain('data-testid="ask-preview-text"');
    expect(askHtml).toContain("Cửa sổ này không được phép.");
    expect(askHtml).toContain('data-testid="ask-preview" disabled=""');
    expect(askHtml).toContain('data-testid="ask-copy" disabled=""');

    const diagHtml = renderToStaticMarkup(
      <DiagnosticsScreen
        accounts={[makeAccount()]}
        initialReport={makeSampleReport()}
        opsUnauthorized={true}
        onClose={() => undefined}
      />,
    );
    expect(diagHtml).not.toContain('data-testid="diagnostics-steps-list"');
    expect(diagHtml).not.toContain('data-testid="diagnostics-step-cli"');
    expect(diagHtml).toContain('data-testid="diagnostics-error"');
    expect(diagHtml).toContain("Cửa sổ này không được phép.");
    expect(diagHtml).toContain('data-testid="diagnostics-account-select" disabled=""');
    expect(diagHtml).toContain('data-testid="diagnostics-ask-kind" disabled=""');
    expect(diagHtml).toContain('data-testid="diagnostics-run" disabled=""');
  });

  it("ignores in-flight diagnostic report once unauthorized flips true and locks locally on ERR_UNAUTHORIZED", async () => {
    let resolveRun!: (report: DiagnosticReport) => void;
    const runningRef = { current: false };
    const unauthorizedRef = { current: false };
    const mountedRef = { current: true };
    const setReport = vi.fn();
    const setErrorMessage = vi.fn();
    const setLocalUnauthorized = vi.fn();
    const setRunning = vi.fn();
    const setSelectedAccountId = vi.fn();
    const onUnauthorized = vi.fn();
    const onClose = vi.fn();

    const firstRun = executeDiagnosticsRun({
      accountId: "cdx_1",
      runningRef,
      unauthorizedRef,
      mountedRef,
      runDiagnostics: () =>
        new Promise<DiagnosticReport>((resolve) => {
          resolveRun = resolve;
        }),
      setRunning,
      setErrorMessage,
      setReport,
      setLocalUnauthorized,
      setSelectedAccountId,
      onUnauthorized,
      onClose,
    });
    expect(runningRef.current).toBe(true);
    unauthorizedRef.current = true;
    resolveRun(makeSampleReport());
    await firstRun;
    expect(setReport).not.toHaveBeenCalled();
    expect(runningRef.current).toBe(false);

    // Separate flow: backend rejects with ERR_UNAUTHORIZED -> local lock + callbacks + short-circuit second call
    const localAuthRef = { current: false };
    const runMock = vi.fn().mockRejectedValue({
      code: "ERR_UNAUTHORIZED",
      message: "Unauthorized window",
    });
    const setReport2 = vi.fn();
    const setError2 = vi.fn();
    const setLocalAuth2 = vi.fn((next: boolean) => {
      localAuthRef.current = next;
    });
    const onUnauth2 = vi.fn();
    const onClose2 = vi.fn();

    await executeDiagnosticsRun({
      accountId: "cdx_1",
      runningRef: { current: false },
      unauthorizedRef: localAuthRef,
      mountedRef: { current: true },
      runDiagnostics: runMock,
      setRunning: vi.fn(),
      setErrorMessage: setError2,
      setReport: setReport2,
      setLocalUnauthorized: setLocalAuth2,
      setSelectedAccountId: vi.fn(),
      onUnauthorized: onUnauth2,
      onClose: onClose2,
    });
    expect(localAuthRef.current).toBe(true);
    expect(setLocalAuth2).toHaveBeenCalledWith(true);
    expect(setReport2).toHaveBeenCalledWith(null);
    expect(setError2).toHaveBeenLastCalledWith("Cửa sổ này không được phép.");
    expect(onUnauth2).toHaveBeenCalledTimes(1);
    expect(onClose2).toHaveBeenCalledTimes(1);

    await executeDiagnosticsRun({
      accountId: "cdx_1",
      runningRef: { current: false },
      unauthorizedRef: localAuthRef,
      mountedRef: { current: true },
      runDiagnostics: runMock,
      setRunning: vi.fn(),
      setErrorMessage: setError2,
      setReport: setReport2,
      setLocalUnauthorized: setLocalAuth2,
      setSelectedAccountId: vi.fn(),
      onUnauthorized: onUnauth2,
      onClose: onClose2,
    });
    expect(runMock).toHaveBeenCalledTimes(1);
  });
});
