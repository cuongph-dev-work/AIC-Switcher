import { useState } from "react";
import { AlertCircle, Copy, KeyRound, RotateCw } from "lucide-react";
import { AskAiBox } from "./AskAiBox";
import type { AssistanceKind, FailoverThreshold, ProxyConfig, ProxyStatus } from "../types";
import {
  getProxyStatusMeta,
  redactSensitiveUiText,
  shouldShowProxyStartButton,
} from "../utils/messages";

const FAILOVER_OPTIONS: readonly FailoverThreshold[] = [10, 5, 0];

interface ProxyControlDeckProps {
  proxyConfig: ProxyConfig;
  proxyStatus: ProxyStatus;
  togglingProxy: boolean;
  opsUnauthorized?: boolean;
  onSetFailover: (pct: FailoverThreshold) => Promise<void>;
  onToggleProxy: () => Promise<void>;
  onCopyEndpoint: () => Promise<void>;
  onCopyLanEndpoint: () => Promise<void>;
  onCopyKey: () => Promise<void>;
  onOpenRotateKey: (triggerEl: HTMLElement) => void;
  onOpenKeysModal: (triggerEl: HTMLElement) => void;
  onOpsUnauthorized?: () => void;
}

export function ProxyControlDeck({
  proxyConfig,
  proxyStatus,
  togglingProxy,
  opsUnauthorized = false,
  onSetFailover,
  onToggleProxy,
  onCopyEndpoint,
  onCopyLanEndpoint,
  onCopyKey,
  onOpenRotateKey,
  onOpenKeysModal,
  onOpsUnauthorized,
}: ProxyControlDeckProps) {
  const [askKind, setAskKind] = useState<Extract<AssistanceKind, "provider" | "synara">>("provider");
  const proxyStartMode = shouldShowProxyStartButton(proxyStatus);
  const proxyMeta = getProxyStatusMeta(proxyStatus, proxyConfig.port);
  const maskedKey = `${proxyConfig.keyPrefix}••••${proxyConfig.keyLast4}`;
  const safeProxyError = proxyStatus.error
    ? redactSensitiveUiText(proxyStatus.error).trim()
    : "";
  const extraCount = proxyConfig.extraKeys.length;
  const totalKeyCount = 1 + extraCount;
  const lanUrls = proxyStatus.lanBaseUrls;
  const primaryLanUrl = lanUrls[0] ?? null;
  const lanMoreCount = lanUrls.length > 1 ? lanUrls.length - 1 : 0;

  return (
    <section className="card proxy-deck" aria-label="Codex Local Proxy control">
      <div className="proxy-deck-top">
        <div className="proxy-deck-status">
          <span className={`status-dot status-dot--${proxyStatus.state}`} />
          <div className="proxy-deck-status-text">
            <div className="proxy-deck-title-row">
              <span className="proxy-deck-title">{proxyMeta.label}</span>
              {proxyConfig.allowLan ? (
                <span
                  className={`lan-badge ${
                    proxyStatus.state === "running"
                      ? "lan-badge--running"
                      : "lan-badge--neutral"
                  }`}
                  data-testid="codex-proxy-lan-badge"
                >
                  LAN
                </span>
              ) : null}
            </div>
            <div className="proxy-deck-serving">{proxyMeta.deckSubline}</div>
          </div>
        </div>

        <div className="proxy-deck-controls">
          <div className="segmented-group">
            <span className="segmented-label">Failover at</span>
            <div className="segmented" role="group" aria-label="Failover threshold">
              {FAILOVER_OPTIONS.map((pct) => (
                <button
                  key={pct}
                  type="button"
                  className={`segmented-btn ${
                    proxyConfig.failoverRemainingPct === pct
                      ? "segmented-btn--active"
                      : ""
                  }`}
                  data-testid={`codex-failover-${pct}-btn`}
                  aria-pressed={proxyConfig.failoverRemainingPct === pct}
                  onClick={() => void onSetFailover(pct)}
                >
                  {pct}%
                </button>
              ))}
            </div>
          </div>

          <button
            type="button"
            className={`btn ${proxyStartMode ? "btn--primary" : ""}`}
            data-testid="codex-proxy-toggle-btn"
            disabled={togglingProxy}
            onClick={() => void onToggleProxy()}
          >
            {proxyStartMode ? "Start" : "Stop"}
          </button>
        </div>
      </div>

      {proxyStatus.state === "errored" && safeProxyError ? (
        <div className="inline-alert" role="alert">
          <AlertCircle size={14} />
          <span>{safeProxyError}</span>
        </div>
      ) : null}

      <div className="patchbay-strip">
        <div className="patchbay-group">
          <span className="patchbay-label">Endpoint</span>
          <span className="patchbay-value mono tabular">
            http://127.0.0.1:{proxyConfig.port}/v1
          </span>
          <button
            type="button"
            className="icon-btn"
            data-testid="codex-copy-endpoint-btn"
            aria-label="Copy proxy endpoint"
            onClick={() => void onCopyEndpoint()}
          >
            <Copy size={13} />
          </button>
        </div>

        {proxyConfig.allowLan && primaryLanUrl ? (
          <div className="patchbay-group">
            <span className="patchbay-label">LAN</span>
            <span
              className="patchbay-value mono tabular"
              data-testid="codex-lan-endpoint-value"
              title={lanUrls.join("\n")}
            >
              {primaryLanUrl}
              {lanMoreCount > 0 ? ` +${lanMoreCount} more` : ""}
            </span>
            <button
              type="button"
              className="icon-btn"
              data-testid="codex-copy-lan-endpoint-btn"
              aria-label="Copy LAN endpoint"
              onClick={() => void onCopyLanEndpoint()}
            >
              <Copy size={13} />
            </button>
          </div>
        ) : null}

        <div className="patchbay-group">
          <span className="patchbay-label">API key</span>
          <span className="patchbay-value mono tabular">{maskedKey}</span>
          <button
            type="button"
            className="icon-btn"
            data-testid="codex-copy-key-btn"
            aria-label="Copy API key"
            onClick={() => void onCopyKey()}
          >
            <Copy size={13} />
          </button>
          <button
            type="button"
            className="icon-btn"
            data-testid="codex-rotate-key-btn"
            aria-label="Rotate API key"
            onClick={(e) => onOpenRotateKey(e.currentTarget)}
          >
            <RotateCw size={13} />
          </button>
          <button
            type="button"
            className="btn btn--sm"
            data-testid="codex-manage-keys-btn"
            disabled={opsUnauthorized}
            onClick={(e) => onOpenKeysModal(e.currentTarget)}
          >
            <KeyRound size={12} />
            <span>Keys ({totalKeyCount})</span>
          </button>
        </div>
      </div>

      <details className="patchbay-ask-ai" data-testid="patchbay-ask-ai">
        <summary className="patchbay-ask-summary">
          Hướng dẫn cấu hình Provider / Synara (Ask AI)
        </summary>
        <div className="patchbay-ask-content">
          <div className="segmented" role="group" aria-label="Chọn mẫu cấu hình">
            <button
              type="button"
              className={`segmented-btn ${askKind === "provider" ? "segmented-btn--active" : ""}`}
              aria-pressed={askKind === "provider"}
              onClick={() => setAskKind("provider")}
            >
              Provider Local
            </button>
            <button
              type="button"
              className={`segmented-btn ${askKind === "synara" ? "segmented-btn--active" : ""}`}
              aria-pressed={askKind === "synara"}
              onClick={() => setAskKind("synara")}
            >
              Synara Client
            </button>
          </div>
          <AskAiBox
            kind={askKind}
            compact
            opsUnauthorized={opsUnauthorized}
            onUnauthorized={onOpsUnauthorized}
          />
        </div>
      </details>
    </section>
  );
}
