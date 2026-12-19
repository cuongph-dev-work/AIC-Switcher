import { Children, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { TrayPopover } from "../screens/TrayPopover";
import type { ProxyApiKeyMeta, ProxyConfig, ProxyStatus } from "../types";
import { MESSAGES } from "../utils/messages";
import { decideCreateProxyKeySubmit } from "../utils/proxyKeysController";
import { RotateKeyModal } from "./CodexModals";
import { ProxyControlDeck } from "./ProxyControlDeck";
import { ProxyKeyCreateForm, ProxyKeysModal } from "./ProxyKeysModal";

function makeExtraKeys(count: number): ProxyApiKeyMeta[] {
  return Array.from({ length: count }, (_, idx) => ({
    id: `pkey_${idx.toString(16).padStart(8, "0")}`,
    name: `Device ${idx + 1}`,
    keyPrefix: "aisw_",
    keyLast4: `k${String(idx).padStart(3, "0")}`,
    enabled: idx % 2 === 0,
    createdAt: "2026-12-18T00:00:00Z",
    lastUsedAt: idx === 0 ? "2026-12-18T00:00:00Z" : null,
  }));
}

function makeProxyConfig(overrides?: Partial<ProxyConfig>): ProxyConfig {
  return {
    bindHost: overrides?.allowLan ? "0.0.0.0" : "127.0.0.1",
    allowLan: false,
    port: 8783,
    maxBodyBytes: 67_108_864,
    failoverRemainingPct: 5,
    keyPrefix: "aisw_",
    keyLast4: "7f3a",
    extraKeys: [],
    ...overrides,
  };
}

function makeProxyStatus(overrides?: Partial<ProxyStatus>): ProxyStatus {
  return {
    state: "running",
    baseUrl: "http://127.0.0.1:8783/v1",
    lanBaseUrls: [],
    servingAccountId: "default-codex",
    servingAccountName: "Machine Default",
    error: null,
    ...overrides,
  };
}

const noop = () => undefined;
const noopAsync = async () => undefined;

describe("ProxyControlDeck, ProxyKeysModal, RotateKeyModal & TrayPopover", () => {
  it("renders LAN badge across running/stopped/errored, +N more LAN URLs, and Keys (N) counter", () => {
    const offHtml = renderToStaticMarkup(
      <ProxyControlDeck
        proxyConfig={makeProxyConfig()}
        proxyStatus={makeProxyStatus()}
        togglingProxy={false}
        onSetFailover={noopAsync}
        onToggleProxy={noopAsync}
        onCopyEndpoint={noopAsync}
        onCopyLanEndpoint={noopAsync}
        onCopyKey={noopAsync}
        onOpenRotateKey={noop}
        onOpenKeysModal={noop}
      />,
    );
    expect(offHtml).not.toContain('data-testid="codex-proxy-lan-badge"');
    expect(offHtml).not.toContain('data-testid="codex-lan-endpoint-value"');
    expect(offHtml).toContain('data-testid="codex-manage-keys-btn"');
    expect(offHtml).toContain("Keys (1)");

    for (const state of ["running", "stopped", "errored"] as const) {
      const onHtml = renderToStaticMarkup(
        <ProxyControlDeck
          proxyConfig={makeProxyConfig({
            allowLan: true,
            extraKeys: makeExtraKeys(2),
          })}
          proxyStatus={makeProxyStatus({
            state,
            lanBaseUrls: [
              "http://192.168.1.50:8783/v1",
              "http://10.0.0.5:8783/v1",
            ],
          })}
          togglingProxy={false}
          onSetFailover={noopAsync}
          onToggleProxy={noopAsync}
          onCopyEndpoint={noopAsync}
          onCopyLanEndpoint={noopAsync}
          onCopyKey={noopAsync}
          onOpenRotateKey={noop}
          onOpenKeysModal={noop}
        />,
      );
      expect(onHtml).toContain('data-testid="codex-proxy-lan-badge"');
      expect(onHtml).toContain(
        state === "running" ? "lan-badge--running" : "lan-badge--neutral",
      );
      expect(onHtml).toContain('data-testid="codex-lan-endpoint-value"');
      expect(onHtml).toContain("http://192.168.1.50:8783/v1 +1 more");
      expect(onHtml).toContain('data-testid="codex-copy-lan-endpoint-btn"');
      expect(onHtml).toContain("Keys (3)");
    }
  });

  it("renders ProxyKeysModal empty state, extra key rows, 20/20 cap UI, and Primary-only Rotate note", () => {
    const emptyModal = renderToStaticMarkup(
      <ProxyKeysModal
        proxyConfig={makeProxyConfig()}
        onCommitSnapshot={noop}
        onShowAlert={noop}
        onOpenRotatePrimary={noop}
        onClose={noop}
      />,
    );
    expect(emptyModal).toContain('data-testid="codex-proxy-keys-modal"');
    expect(emptyModal).toContain('data-testid="codex-proxy-keys-close-btn"');
    expect(emptyModal).toContain('aria-label="Close proxy keys manager"');
    expect(emptyModal).toContain('id="proxy-key-create-form"');
    expect(emptyModal).toMatch(/<form[^>]*id="proxy-key-create-form"[^>]*novalidate/i);
    expect(emptyModal).not.toMatch(/maxlength=/i);
    expect(emptyModal).toContain('data-testid="proxy-key-name-input"');
    expect(emptyModal).toContain('data-testid="proxy-key-create-btn"');
    expect(emptyModal).toContain('data-testid="proxy-key-primary-row"');
    expect(emptyModal).toContain('data-testid="proxy-key-primary-copy-btn"');
    expect(emptyModal).toContain('data-testid="proxy-key-primary-rotate-btn"');
    expect(emptyModal).toContain('data-testid="proxy-key-extra-empty"');

    const keys = makeExtraKeys(2);
    const listModal = renderToStaticMarkup(
      <ProxyKeysModal
        proxyConfig={makeProxyConfig({ extraKeys: keys })}
        onCommitSnapshot={noop}
        onShowAlert={noop}
        onOpenRotatePrimary={noop}
        onClose={noop}
      />,
    );
    expect(listModal).not.toContain('data-testid="proxy-key-extra-empty"');
    expect(listModal).toContain(`data-testid="proxy-key-row-${keys[0].id}"`);
    expect(listModal).toContain(`data-testid="proxy-key-copy-${keys[0].id}-btn"`);
    expect(listModal).toContain(`data-testid="proxy-key-toggle-${keys[0].id}-btn"`);
    expect(listModal).toContain(`data-testid="proxy-key-rename-${keys[0].id}-btn"`);
    expect(listModal).toContain(`data-testid="proxy-key-delete-${keys[0].id}-btn"`);
    expect(listModal).toContain("Disabled");
    expect(listModal).toContain("Last used: Never");

    const cappedModal = renderToStaticMarkup(
      <ProxyKeysModal
        proxyConfig={makeProxyConfig({ extraKeys: makeExtraKeys(20) })}
        onCommitSnapshot={noop}
        onShowAlert={noop}
        onOpenRotatePrimary={noop}
        onClose={noop}
      />,
    );
    expect(cappedModal).toContain('data-testid="proxy-key-limit-hint"');
    expect(cappedModal).toContain(MESSAGES.MSG34);
    expect(cappedModal).toContain("Limit 20/20 reached");
    const nameInputMatch = cappedModal.match(
      /<input[^>]*data-testid="proxy-key-name-input"[^>]*>/,
    );
    expect(nameInputMatch?.[0]).not.toMatch(/\bdisabled\b/);
    const createBtnMatch = cappedModal.match(
      /<button[^>]*data-testid="proxy-key-create-btn"[^>]*>/,
    );
    expect(createBtnMatch?.[0]).toMatch(/\bdisabled\b/);

    const rotateModal = renderToStaticMarkup(
      <RotateKeyModal
        submitting={false}
        serverError={MESSAGES.MSG17}
        onConfirm={noopAsync}
        onClose={noop}
      />,
    );
    expect(rotateModal).toContain("Primary Key");
    expect(rotateModal).toContain("API key phụ");
    expect(rotateModal).toContain('role="alert"');
    expect(rotateModal).toContain(MESSAGES.MSG17);
  });

  it("keeps TrayPopover compact without LAN or key management controls", () => {
    const trayHtml = renderToStaticMarkup(<TrayPopover />);
    expect(trayHtml).toContain('data-testid="tray-popover-root"');
    expect(trayHtml).not.toContain('data-testid="settings-allow-lan-toggle"');
    expect(trayHtml).not.toContain('data-testid="codex-manage-keys-btn"');
    expect(trayHtml).not.toContain('data-testid="settings-lan-urls"');
  });

  it("triggers Enter key submission in ProxyKeyCreateForm at 20/20 cap so MSG34 shows even when submit button is disabled", () => {
    function findByTestId(node: ReactNode, testId: string): ReactElement<Record<string, unknown>> | null {
      if (!isValidElement(node)) return null;
      const props = node.props as Record<string, unknown>;
      if (props["data-testid"] === testId) {
        return node as ReactElement<Record<string, unknown>>;
      }
      for (const child of Children.toArray(props.children as ReactNode)) {
        const hit = findByTestId(child, testId);
        if (hit) return hit;
      }
      return null;
    }

    const onSubmitAtCap = vi.fn();
    const cappedTree = ProxyKeyCreateForm({
      createName: "New Device",
      creating: false,
      modalFlags: { isAtLimit: true, createDisabled: true },
      onChangeName: noop,
      onSubmitCreate: onSubmitAtCap,
    });
    const inputAtCap = findByTestId(cappedTree, "proxy-key-name-input");
    expect(inputAtCap).not.toBeNull();
    const onKeyDownAtCap = inputAtCap?.props.onKeyDown as (evt: {
      key: string;
      nativeEvent: { isComposing: boolean };
      preventDefault: () => void;
    }) => void;

    // Non-composing Enter at 20/20 cap prevents native blocked submission and invokes submit handler -> MSG34
    const preventCap = vi.fn();
    onKeyDownAtCap({
      key: "Enter",
      nativeEvent: { isComposing: false },
      preventDefault: preventCap,
    });
    expect(preventCap).toHaveBeenCalledTimes(1);
    expect(onSubmitAtCap).toHaveBeenCalledTimes(1);
    expect(
      decideCreateProxyKeySubmit({ creating: false, extraKeyCount: 20, rawName: "New Device" }),
    ).toEqual({ action: "error", message: MESSAGES.MSG34 });

    // IME composing Enter does not fire submit prematurely
    const preventIme = vi.fn();
    onKeyDownAtCap({
      key: "Enter",
      nativeEvent: { isComposing: true },
      preventDefault: preventIme,
    });
    expect(preventIme).not.toHaveBeenCalled();
    expect(onSubmitAtCap).toHaveBeenCalledTimes(1);

    // Enabled state (< 20 keys, not creating) leaves Enter to native <form onSubmit> (no double submit)
    const onSubmitNormal = vi.fn();
    const normalTree = ProxyKeyCreateForm({
      createName: "Laptop",
      creating: false,
      modalFlags: { isAtLimit: false, createDisabled: false },
      onChangeName: noop,
      onSubmitCreate: onSubmitNormal,
    });
    const inputNormal = findByTestId(normalTree, "proxy-key-name-input");
    const onKeyDownNormal = inputNormal?.props.onKeyDown as (evt: {
      key: string;
      nativeEvent: { isComposing: boolean };
      preventDefault: () => void;
    }) => void;
    const preventNormal = vi.fn();
    onKeyDownNormal({
      key: "Enter",
      nativeEvent: { isComposing: false },
      preventDefault: preventNormal,
    });
    expect(preventNormal).not.toHaveBeenCalled();
    expect(onSubmitNormal).not.toHaveBeenCalled();

    // Enabled state native <form onSubmit> calls preventDefault and invokes submit handler
    expect(normalTree.type).toBe("form");
    const onFormSubmit = (normalTree.props as {
      onSubmit: (evt: { preventDefault: () => void }) => void;
    }).onSubmit;
    const preventFormSubmit = vi.fn();
    onFormSubmit({ preventDefault: preventFormSubmit });
    expect(preventFormSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmitNormal).toHaveBeenCalledTimes(1);

    // Creating state (< 20 keys, creating: true -> createDisabled: true) blocks native Enter and routes via onSubmitCreate
    const onSubmitCreating = vi.fn();
    const creatingTree = ProxyKeyCreateForm({
      createName: "Laptop",
      creating: true,
      modalFlags: { isAtLimit: false, createDisabled: true },
      onChangeName: noop,
      onSubmitCreate: onSubmitCreating,
    });
    const inputCreating = findByTestId(creatingTree, "proxy-key-name-input");
    const onKeyDownCreating = inputCreating?.props.onKeyDown as (evt: {
      key: string;
      nativeEvent: { isComposing: boolean };
      preventDefault: () => void;
    }) => void;
    const preventCreating = vi.fn();
    onKeyDownCreating({
      key: "Enter",
      nativeEvent: { isComposing: false },
      preventDefault: preventCreating,
    });
    expect(preventCreating).toHaveBeenCalledTimes(1);
    expect(onSubmitCreating).toHaveBeenCalledTimes(1);
    expect(
      decideCreateProxyKeySubmit({ creating: true, extraKeyCount: 5, rawName: "Laptop" }),
    ).toEqual({ action: "ignore" });
  });
});
