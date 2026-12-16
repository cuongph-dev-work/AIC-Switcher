import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  ExternalLink,
  Layers,
  Lock,
  Power,
  RefreshCw,
  X,
} from "lucide-react";
import { api, extractErrorPayload, listenEvent } from "../tauri";
import type { AppSnapshot } from "../types";
import {
  MESSAGES,
  mapErrorToMessage,
  shouldShowProxyStartButton,
} from "../utils/messages";
import { sendWindowsNotification } from "../utils/notifications";
import {
  formatRemainingPct,
  getCodexRowStatus,
  sortAntigravityAccounts,
  type TrayGlyph,
} from "../utils/quota";

function TrayCodexGlyph({ glyph }: { glyph: TrayGlyph }) {
  switch (glyph) {
    case "alert-red":
      return (
        <span className="tray-glyph tray-glyph--critical" aria-hidden="true">
          <AlertCircle size={12} />
        </span>
      );
    case "lock":
      return (
        <span className="tray-glyph tray-glyph--amber" aria-hidden="true">
          <Lock size={12} />
        </span>
      );
    case "dot-amber":
      return <span className="tray-dot tray-dot--amber" aria-hidden="true" />;
    case "alert-amber":
      return (
        <span className="tray-glyph tray-glyph--amber" aria-hidden="true">
          <AlertTriangle size={12} />
        </span>
      );
    case "dot-red":
      return <span className="tray-dot tray-dot--critical" aria-hidden="true" />;
    case "check-green":
      return (
        <span className="tray-glyph tray-glyph--pine" aria-hidden="true">
          <Check size={12} />
        </span>
      );
    case "dot-gray":
      return <span className="tray-dot tray-dot--muted" aria-hidden="true" />;
  }
}

export function TrayPopover() {
  const [snapshot, setSnapshot] = useState<AppSnapshot | null>(null);
  const [alertText, setAlertText] = useState<string | null>(null);
  const [swappingId, setSwappingId] = useState<string | null>(null);
  const [togglingProxy, setTogglingProxy] = useState(false);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  const focusDefaultItem = useCallback(() => {
    const root = rootRef.current;
    if (!root) return;
    const firstAgy = root.querySelector<HTMLElement>('[data-testid^="tray-agy-row-"]');
    const fallback = root.querySelector<HTMLElement>(
      '[data-testid="tray-toggle-proxy-btn"]',
    );
    (firstAgy ?? fallback)?.focus();
  }, []);

  const refreshFromBackend = useCallback(async () => {
    try {
      const snap = await api.getSnapshot();
      setSnapshot(snap);
    } catch (err: unknown) {
      setAlertText(mapErrorToMessage("generic", extractErrorPayload(err)));
    }
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const snap = await api.getSnapshot();
        if (active) {
          setSnapshot(snap);
        }
      } catch (err: unknown) {
        if (active) {
          setAlertText(mapErrorToMessage("generic", extractErrorPayload(err)));
        }
      }
    })();

    let unlisten: (() => void) | null = null;
    void listenEvent("snapshot-changed", (nextSnap) => {
      if (active) {
        setSnapshot(nextSnap);
      }
    }).then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });

    const handleWindowFocus = () => {
      void refreshFromBackend();
      window.requestAnimationFrame(focusDefaultItem);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void refreshFromBackend();
        window.requestAnimationFrame(focusDefaultItem);
      }
    };

    window.addEventListener("focus", handleWindowFocus);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      active = false;
      unlisten?.();
      window.removeEventListener("focus", handleWindowFocus);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [focusDefaultItem, refreshFromBackend]);

  const hasSnapshot = snapshot !== null;
  useEffect(() => {
    if (hasSnapshot) {
      focusDefaultItem();
    }
  }, [hasSnapshot, focusDefaultItem]);

  const topCodex = useMemo(() => {
    if (!snapshot) return [];
    return [...snapshot.codexAccounts]
      .sort((a, b) => a.order - b.order)
      .slice(0, 5);
  }, [snapshot]);

  const topAgy = useMemo(() => {
    if (!snapshot) return [];
    return sortAntigravityAccounts(snapshot.antigravityAccounts).slice(0, 5);
  }, [snapshot]);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      void api.windowControl({ action: "hide_tray" });
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const root = rootRef.current;
    if (!root) return;
    const focusables = Array.from(
      root.querySelectorAll<HTMLElement>("button:not([disabled])"),
    );
    if (focusables.length === 0) return;
    e.preventDefault();
    const currentIdx = focusables.indexOf(document.activeElement as HTMLElement);
    const delta = e.key === "ArrowDown" ? 1 : -1;
    const nextIdx =
      currentIdx < 0
        ? 0
        : (currentIdx + delta + focusables.length) % focusables.length;
    focusables[nextIdx].focus();
  };

  const handleToggleProxy = async () => {
    if (!snapshot) return;
    setTogglingProxy(true);
    setAlertText(null);
    const shouldStart = shouldShowProxyStartButton(snapshot.proxyStatus);
    try {
      const next = shouldStart
        ? await api.startCodexProxy()
        : await api.stopCodexProxy();
      setSnapshot(next);
    } catch (err: unknown) {
      setAlertText(
        mapErrorToMessage("proxy_toggle", extractErrorPayload(err), {
          port: snapshot.proxyConfig.port,
        }),
      );
      void refreshFromBackend();
    } finally {
      setTogglingProxy(false);
    }
  };

  const handleRefreshAll = async () => {
    setRefreshingAll(true);
    setAlertText(null);
    try {
      const next = await api.refreshAllQuotas({ toolId: null, force: true });
      setSnapshot(next);
    } catch (err: unknown) {
      setAlertText(
        mapErrorToMessage("refresh_all", extractErrorPayload(err)),
      );
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleAgyRowClick = async (accountId: string) => {
    if (!snapshot) return;
    const acc = snapshot.antigravityAccounts.find((a) => a.id === accountId);
    if (!acc) return;

    if (acc.id === snapshot.activeAntigravityAccountId) {
      setAlertText(MESSAGES.MSG10);
      return;
    }

    if (acc.state === "needs-login") {
      await api.windowControl({
        action: "open_main",
        initialTab: "antigravity",
        focusAccountId: acc.id,
      });
      return;
    }

    setSwappingId(acc.id);
    setAlertText(null);
    try {
      const res = await api.swapAntigravityAccount({ accountId: acc.id });
      setSnapshot(res.snapshot);
      await sendWindowsNotification("AI Switcher", res.handoffReminder);
    } catch (err: unknown) {
      setAlertText(mapErrorToMessage("agy_swap", extractErrorPayload(err)));
    } finally {
      setSwappingId(null);
    }
  };

  const proxyStartMode = snapshot
    ? shouldShowProxyStartButton(snapshot.proxyStatus)
    : true;
  const proxyPillText = !snapshot
    ? "Loading"
    : snapshot.proxyStatus.state === "running"
      ? `• Running :${snapshot.proxyConfig.port}`
      : snapshot.proxyStatus.state === "errored"
        ? "Error"
        : "Stopped";

  const bothEmpty =
    snapshot != null &&
    snapshot.codexAccounts.length === 0 &&
    snapshot.antigravityAccounts.length === 0;

  return (
    <div
      ref={rootRef}
      className="tray-root"
      data-testid="tray-popover-root"
      onKeyDown={handleKeyDown}
    >
      <header className="tray-header">
        <div className="tray-brand">
          <span className="brand-badge" aria-hidden="true">
            <Layers size={12} />
          </span>
          <span>AI Switcher</span>
        </div>
        <span
          className={`tray-proxy-pill ${
            snapshot ? `tray-proxy-pill--${snapshot.proxyStatus.state}` : ""
          } mono tabular`}
          data-testid="tray-proxy-pill"
        >
          {proxyPillText}
        </span>
      </header>

      {alertText ? (
        <div className="tray-alert" role="alert">
          <span className="alert-banner-text">{alertText}</span>
          <button
            type="button"
            className="icon-btn icon-btn--ghost"
            aria-label="Dismiss tray alert"
            onClick={() => setAlertText(null)}
          >
            <X size={12} />
          </button>
        </div>
      ) : null}

      {!snapshot ? (
        <div className="tray-empty-global">
          <p className="empty-desc">Loading account status...</p>
        </div>
      ) : bothEmpty ? (
        <div className="tray-empty-global">
          <p className="empty-title">No accounts added</p>
          <p className="empty-desc">
            Open AI Switcher to import ~/.codex or sign in to Antigravity.
          </p>
        </div>
      ) : (
        <div className="tray-body">
          <section className="tray-section" aria-label="Codex Pool">
            <div className="tray-section-head">
              <span>Codex Pool</span>
              <span>Fill-first · left</span>
            </div>
            {topCodex.length === 0 ? (
              <div className="tray-empty-line">No Codex accounts</div>
            ) : (
              <div className="tray-list">
                {topCodex.map((acc) => {
                  const status = getCodexRowStatus(
                    acc,
                    snapshot.proxyConfig,
                    snapshot.proxyStatus,
                  );
                  const pctText = formatRemainingPct(
                    acc.quota?.fiveHour.remainingPct,
                    Boolean(acc.quota?.error),
                  );
                  return (
                    <div
                      key={acc.id}
                      className="tray-codex-row"
                      data-testid={`tray-codex-row-${acc.id}`}
                    >
                      <div className="tray-row-left">
                        <TrayCodexGlyph glyph={status.trayGlyph} />
                        <span className="tray-row-name" title={acc.name}>
                          {acc.name}
                        </span>
                      </div>
                      <span className="mono tabular">{pctText}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="tray-section" aria-label="Antigravity sessions">
            <div className="tray-section-head">
              <span>Antigravity</span>
              <span>Click to swap</span>
            </div>
            {topAgy.length === 0 ? (
              <div className="tray-empty-line">No Antigravity accounts</div>
            ) : (
              <div className="tray-list">
                {topAgy.map((acc) => {
                  const isActive = acc.id === snapshot.activeAntigravityAccountId;
                  const isNeedsLogin = acc.state === "needs-login";
                  const pctText = formatRemainingPct(
                    acc.quota?.fiveHour.remainingPct,
                    Boolean(acc.quota?.error),
                  );
                  return (
                    <button
                      key={acc.id}
                      type="button"
                      className={`tray-agy-row ${
                        isActive ? "tray-agy-row--active" : ""
                      }`}
                      data-testid={`tray-agy-row-${acc.id}`}
                      disabled={swappingId !== null}
                      onClick={() => void handleAgyRowClick(acc.id)}
                    >
                      <div className="tray-row-left">
                        {isActive ? (
                          <span className="tray-glyph tray-glyph--pine" aria-hidden="true">
                            <Check size={12} />
                          </span>
                        ) : isNeedsLogin ? (
                          <span
                            className="tray-glyph tray-glyph--critical"
                            aria-hidden="true"
                          >
                            <AlertCircle size={12} />
                          </span>
                        ) : (
                          <span className="tray-dot tray-dot--muted" aria-hidden="true" />
                        )}
                        <span className="tray-row-name" title={acc.email}>
                          {acc.name && acc.name !== acc.email ? acc.name : acc.email}
                        </span>
                      </div>
                      <span className="mono tabular">{pctText}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      <footer className="tray-footer">
        <button
          type="button"
          className="tray-footer-btn"
          data-testid="tray-toggle-proxy-btn"
          disabled={!snapshot || togglingProxy}
          onClick={() => void handleToggleProxy()}
        >
          <Power size={11} />
          <span>{proxyStartMode ? "Start" : "Stop"}</span>
        </button>
        <button
          type="button"
          className="tray-footer-btn"
          data-testid="tray-refresh-all-btn"
          disabled={!snapshot || refreshingAll}
          onClick={() => void handleRefreshAll()}
        >
          <RefreshCw size={11} className={refreshingAll ? "spin" : undefined} />
          <span>Refresh</span>
        </button>
        <button
          type="button"
          className="tray-footer-btn"
          data-testid="tray-open-main-btn"
          onClick={() => void api.windowControl({ action: "open_main" })}
        >
          <ExternalLink size={11} />
          <span>Open</span>
        </button>
        <button
          type="button"
          className="tray-footer-btn"
          data-testid="tray-quit-btn"
          onClick={() => void api.windowControl({ action: "quit_app" })}
        >
          <span>Quit</span>
        </button>
      </footer>
    </div>
  );
}
