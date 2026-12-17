import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AskAiBox, copyPreviewWithFallback } from "../components/AskAiBox";
import { DiagnosticsScreen } from "./DiagnosticsScreen";
import type { AssistanceKind, DiagnosticReport } from "../types";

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

  it("preserves selectable preview fallback and surfaces alert when clipboard write fails", async () => {
    const failed = await copyPreviewWithFallback("safe preview text", async () => {
      throw new Error("Clipboard permission denied");
    });
    expect(failed.copied).toBe(false);
    expect(failed.errorMessage).toContain("clipboard");
    expect(failed.errorMessage).toContain("thủ công");

    const ok = await copyPreviewWithFallback("safe preview text", async () => undefined);
    expect(ok).toEqual({ copied: true, errorMessage: null });
  });
});
