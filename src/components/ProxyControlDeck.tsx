import { AlertCircle, Copy, Eye, EyeOff, RotateCw } from "lucide-react";
import type { FailoverThreshold, ProxyConfig, ProxyStatus } from "../types";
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
  revealedSecret: string | null;
  onSetFailover: (pct: FailoverThreshold) => Promise<void>;
  onToggleProxy: () => Promise<void>;
  onCopyEndpoint: () => Promise<void>;
  onRevealKey: () => Promise<void>;
  onCopyKey: () => Promise<void>;
  onOpenRotateKey: (triggerEl: HTMLElement) => void;
}

export function ProxyControlDeck({
  proxyConfig,
  proxyStatus,
  togglingProxy,
  revealedSecret,
  onSetFailover,
  onToggleProxy,
  onCopyEndpoint,
  onRevealKey,
  onCopyKey,
  onOpenRotateKey,
}: ProxyControlDeckProps) {
  const proxyStartMode = shouldShowProxyStartButton(proxyStatus);
  const proxyMeta = getProxyStatusMeta(proxyStatus, proxyConfig.port);
  const maskedKey = `${proxyConfig.keyPrefix}••••${proxyConfig.keyLast4}`;
  const safeProxyError = proxyStatus.error
    ? redactSensitiveUiText(proxyStatus.error).trim()
    : "";

  return (
    <section className="card proxy-deck" aria-label="Codex Local Proxy control">
      <div className="proxy-deck-top">
        <div className="proxy-deck-status">
          <span className={`status-dot status-dot--${proxyStatus.state}`} />
          <div className="proxy-deck-status-text">
            <div className="proxy-deck-title">{proxyMeta.label}</div>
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

        <div className="patchbay-group">
          <span className="patchbay-label">API key</span>
          <span className="patchbay-value mono tabular">
            {revealedSecret ?? maskedKey}
          </span>
          <button
            type="button"
            className="icon-btn"
            data-testid="codex-reveal-key-btn"
            aria-label={revealedSecret ? "Hide API key" : "Reveal API key"}
            onClick={() => void onRevealKey()}
          >
            {revealedSecret ? <EyeOff size={13} /> : <Eye size={13} />}
          </button>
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
          <span className="patchbay-tag">For Synara Codex</span>
        </div>
      </div>
    </section>
  );
}
