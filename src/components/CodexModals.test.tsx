import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { AntigravityAccount, CodexAccount } from "../types";
import { AgyRenameModal } from "./AgyModals";
import {
  AddCodexModal,
  CodexRenameModal,
  RotateKeyModal,
  WeeklyLockModal,
} from "./CodexModals";

const sampleCodexAccount: CodexAccount = {
  id: "cdx_test01",
  name: "Work Slot",
  email: "work@example.com",
  plan: "Pro",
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

const sampleAgyAccount: AntigravityAccount = {
  id: "agy_test01",
  email: "dev@example.test",
  name: "Dev Alias",
  initials: "DA",
  plan: null,
  state: "idle",
  quota: null,
  lastUsedAt: null,
};

const noopAsync = async () => {};
const noop = () => {};

describe("modal form attributes and testIds", () => {
  it("AddCodexModal uses custom Unicode scalar validation without HTML maxLength", () => {
    const html = renderToStaticMarkup(
      <AddCodexModal
        initialMode="new_profile"
        initialName=""
        hasDefaultAccount={false}
        submitting={false}
        serverError={null}
        onSubmit={noopAsync}
        onClose={noop}
      />,
    );
    expect(html).toContain('id="codex-add-form"');
    expect(html).toMatch(/<form[^>]*id="codex-add-form"[^>]*novalidate/i);
    expect(html).toContain('data-testid="codex-add-name-input"');
    expect(html).not.toMatch(/maxlength=/i);
  });

  it("CodexRenameModal uses custom Unicode scalar validation without HTML maxLength", () => {
    const html = renderToStaticMarkup(
      <CodexRenameModal
        account={sampleCodexAccount}
        submitting={false}
        serverError={null}
        onSave={noopAsync}
        onClose={noop}
      />,
    );
    expect(html).toContain('id="codex-rename-form"');
    expect(html).toMatch(/<form[^>]*id="codex-rename-form"[^>]*novalidate/i);
    expect(html).toContain('data-testid="codex-rename-input"');
    expect(html).not.toMatch(/maxlength=/i);
  });

  it("WeeklyLockModal disables native HTML5 validation tooltips so MSG02 renders", () => {
    const html = renderToStaticMarkup(
      <WeeklyLockModal
        account={sampleCodexAccount}
        submitting={false}
        serverError={null}
        onSave={noopAsync}
        onClose={noop}
      />,
    );
    expect(html).toContain('id="codex-weekly-lock-form"');
    expect(html).toMatch(/<form[^>]*id="codex-weekly-lock-form"[^>]*novalidate/i);
  });

  it("AgyRenameModal uses custom Unicode scalar validation without HTML maxLength", () => {
    const html = renderToStaticMarkup(
      <AgyRenameModal
        account={sampleAgyAccount}
        submitting={false}
        serverError={null}
        onSave={noopAsync}
        onClose={noop}
      />,
    );
    expect(html).toContain('id="agy-rename-form"');
    expect(html).toMatch(/<form[^>]*id="agy-rename-form"[^>]*novalidate/i);
    expect(html).toContain('data-testid="agy-rename-input"');
    expect(html).not.toMatch(/maxlength=/i);
  });

  it("RotateKeyModal keeps canonical DOM testIds", () => {
    const html = renderToStaticMarkup(
      <RotateKeyModal
        submitting={false}
        serverError={null}
        onConfirm={noopAsync}
        onClose={noop}
      />,
    );
    expect(html).toContain('data-testid="codex-rotate-key-modal"');
    expect(html).toContain('data-testid="codex-rotate-key-confirm-btn"');
    expect(html).toContain('data-testid="codex-rotate-key-cancel-btn"');
  });
});
