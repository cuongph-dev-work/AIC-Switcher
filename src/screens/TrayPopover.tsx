import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  ExternalLink,
  Lock,
  Power,
  RefreshCw,
  X,
} from "lucide-react";
import appIconUrl from "../assets/app-icon.svg";
import { api, extractErrorPayload, listenEvent } from "../tauri";
import type { AppSnapshot, WindowControlRequest } from "../types";
import {
  MESSAGES,
  collectDismissedOnAlertClose,
  filterVisibleWarnings,
  getProxyStatusMeta,
  mapErrorToMessage,
  reconcileDismissedWarnings,
  redactSensitiveUiText,
  shouldShowProxyStartButton,
} from "../utils/messages";
import { sendDesktopNotification } from "../utils/notifications";
import {
  formatRemainingPct,
  getAgyRowStatus,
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

function TrayAgyGlyph({
  needsLogin,
  isActive,
}: {
  needsLogin: boolean;
  isActive: boolean;
}) {
  if (needsLogin) {
    return (
      <span className="tray-glyph tray-glyph--critical" aria-hidden="true">
        <AlertCircle size={12} />
      </span>
    );
  }
  if (isActive) {
    return (
      <span className="tray-glyph tray-glyph--pine" aria-hidden="true">
        <Check size={12} />
      </span>
    );
  }
  return <span className="tray-dot tray-dot--muted" aria-hidden="true" />;
}

export function TrayPopover({
  initialSnapshot = null,
}: {
  initialSnapshot?: AppSnapshot | null;
} = {}) {
  const [snapshot, setSnapshot] = useState<AppSnapshot | null>(initialSnapshot);
  const [alertText, setAlertText] = useState<string | null>(null);
  const [dismissedWarnings, setDismissedWarnings] = useState<Set<string>>(
    () => new Set(),
  );
  const [swappingId, setSwappingId] = useState<string | null>(null);
  const [togglingProxy, setTogglingProxy] = useState(false);
  const [refreshingAll, setRefreshingAll] = useState(false);

  const rootRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);
  const snapshotSeqRef = useRef(0);
  const focusRafRef = useRef<number | null>(null);
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const swappingInFlightRef = useRef(false);
  const togglingProxyInFlightRef = useRef(false);
  const refreshingAllInFlightRef = useRef(false);

  const runWindowControl = useCallback((req: WindowControlRequest) => {
    void api.windowControl(req).catch(() => {
      // Ignore non-fatal window control errors in browser preview
    });
  }, []);

  const focusDefaultItem = useCallback(() => {
    const root = rootRef.current;
    if (!root) return;
    const firstAgy = root.querySelector<HTMLElement>('[data-testid^="tray-agy-row-"]');
    const fallback = root.querySelector<HTMLElement>(
      '[data-testid="tray-toggle-proxy-btn"]',
    );
    (firstAgy ?? fallback)?.focus();
  }, []);

  const scheduleFocusDefaultItem = useCallback(() => {
    if (focusRafRef.current !== null) {
      window.cancelAnimationFrame(focusRafRef.current);
    }
    focusRafRef.current = window.requestAnimationFrame(() => {
      focusRafRef.current = null;
      if (mountedRef.current) {
        focusDefaultItem();
      }
    });
  }, [focusDefaultItem]);

  const refreshFromBackend = useCallback((): Promise<void> => {
    if (refreshInFlightRef.current) {
      return refreshInFlightRef.current;
    }
    const startSeq = snapshotSeqRef.current;
    const req = (async () => {
      try {
        const snap = await api.getSnapshot();
        if (mountedRef.current && snapshotSeqRef.current === startSeq) {
          snapshotSeqRef.current += 1;
          setSnapshot(snap);
        }
      } catch (err: unknown) {
        if (mountedRef.current) {
          setAlertText(mapErrorToMessage("generic", extractErrorPayload(err)));
        }
      } finally {
        refreshInFlightRef.current = null;
      }
    })();
    refreshInFlightRef.current = req;
    return req;
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    let effectActive = true;
    let unlisten: (() => void) | null = null;

    void listenEvent("snapshot-changed", (nextSnap) => {
      if (!effectActive) return;
      snapshotSeqRef.current += 1;
      setSnapshot(nextSnap);
    })
      .then((fn) => {
        if (effectActive) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        if (effectActive) {
          setAlertText("Failed to subscribe to live tray updates.");
        }
      });

    void refreshFromBackend();

    const handleWindowFocus = () => {
      void refreshFromBackend();
      scheduleFocusDefaultItem();
    };

    window.addEventListener("focus", handleWindowFocus);

    return () => {
      effectActive = false;
      mountedRef.current = false;
      if (focusRafRef.current !== null) {
        window.cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
      unlisten?.();
      window.removeEventListener("focus", handleWindowFocus);
    };
  }, [refreshFromBackend, scheduleFocusDefaultItem]);

  const hasSnapshot = snapshot !== null;
  useEffect(() => {
    if (hasSnapshot) {
      scheduleFocusDefaultItem();
    }
  }, [hasSnapshot, scheduleFocusDefaultItem]);

  useEffect(() => {
    setDismissedWarnings((prev) =>
      reconcileDismissedWarnings(prev, snapshot?.warnings ?? []),
    );
  }, [snapshot?.warnings]);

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
      runWindowControl({ action: "hide_tray" });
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
    if (!snapshot || togglingProxyInFlightRef.current) return;
    togglingProxyInFlightRef.current = true;
    setTogglingProxy(true);
    setAlertText(null);
    const shouldStart = shouldShowProxyStartButton(snapshot.proxyStatus);
    const port = snapshot.proxyConfig.port;
    try {
      const next = shouldStart
        ? await api.startCodexProxy()
        : await api.stopCodexProxy();
      if (mountedRef.current) {
        snapshotSeqRef.current += 1;
        setSnapshot(next);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setAlertText(
          mapErrorToMessage("proxy_toggle", extractErrorPayload(err), {
            port,
            platformOs: snapshot?.platformCapabilities.os,
          }),
        );
        void refreshFromBackend();
      }
    } finally {
      togglingProxyInFlightRef.current = false;
      if (mountedRef.current) {
        setTogglingProxy(false);
      }
    }
  };

  const handleRefreshAll = async () => {
    if (refreshingAllInFlightRef.current) return;
    refreshingAllInFlightRef.current = true;
    setRefreshingAll(true);
    setAlertText(null);
    try {
      const next = await api.refreshAllQuotas({ toolId: null, force: true });
      if (mountedRef.current) {
        snapshotSeqRef.current += 1;
        setSnapshot(next);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setAlertText(
          mapErrorToMessage("refresh_all", extractErrorPayload(err)),
        );
      }
    } finally {
      refreshingAllInFlightRef.current = false;
      if (mountedRef.current) {
        setRefreshingAll(false);
      }
    }
  };

  const handleAgyRowClick = async (accountId: string) => {
    if (!snapshot || swappingInFlightRef.current) return;
    const acc = snapshot.antigravityAccounts.find((a) => a.id === accountId);
    if (!acc) return;

    const rowStatus = getAgyRowStatus(acc, snapshot.activeAntigravityAccountId);
    if (rowStatus === "needs-login") {
      runWindowControl({
        action: "open_main",
        initialTab: "antigravity",
        focusAccountId: acc.id,
      });
      return;
    }

    if (rowStatus === "active") {
      setAlertText(MESSAGES.MSG10);
      return;
    }

    swappingInFlightRef.current = true;
    setSwappingId(acc.id);
    setAlertText(null);
    try {
      const res = await api.swapAntigravityAccount({ accountId: acc.id });
      if (mountedRef.current) {
        snapshotSeqRef.current += 1;
        setSnapshot(res.snapshot);
        await sendDesktopNotification(
          "AI Switcher",
          redactSensitiveUiText(res.handoffReminder),
        );
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setAlertText(mapErrorToMessage("agy_swap", extractErrorPayload(err)));
      }
    } finally {
      swappingInFlightRef.current = false;
      if (mountedRef.current) {
        setSwappingId(null);
      }
    }
  };

  const safeAlertText = alertText ? redactSensitiveUiText(alertText).trim() : "";
  const visibleWarnings = useMemo(
    () =>
      filterVisibleWarnings(
        snapshot?.warnings ?? [],
        dismissedWarnings,
        safeAlertText || null,
      ),
    [snapshot?.warnings, dismissedWarnings, safeAlertText],
  );
  const activeTrayAlert = safeAlertText || visibleWarnings[0] || null;
  const isWarningBanner = !safeAlertText && Boolean(visibleWarnings[0]);

  const handleDismissTrayAlert = () => {
    if (safeAlertText) {
      if (snapshot?.warnings.length) {
        setDismissedWarnings((prev) =>
          collectDismissedOnAlertClose(prev, safeAlertText, snapshot.warnings),
        );
      }
      setAlertText(null);
      return;
    }
    const warning = visibleWarnings[0];
    if (warning) {
      setDismissedWarnings((prev) => {
        const next = new Set(prev);
        next.add(warning);
        return next;
      });
    }
  };

  const proxyStartMode = snapshot
    ? shouldShowProxyStartButton(snapshot.proxyStatus)
    : true;
  const proxyPillText = snapshot
    ? getProxyStatusMeta(snapshot.proxyStatus, snapshot.proxyConfig.port).trayPillText
    : "Loading";

  const supportsAgySwitch =
    snapshot?.platformCapabilities?.supportsAgySwitch ?? true;

  const bothEmpty =
    snapshot != null &&
    snapshot.codexAccounts.length === 0 &&
    (!supportsAgySwitch || snapshot.antigravityAccounts.length === 0);

  return (
    <div
      ref={rootRef}
      className="tray-root"
      data-testid="tray-popover-root"
      onKeyDown={handleKeyDown}
    >
      <header className="tray-header">
        <div className="tray-brand">
          <img
            src={appIconUrl}
            alt=""
            aria-hidden="true"
            className="brand-icon-img"
            width={20}
            height={20}
          />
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

      {activeTrayAlert ? (
        <div
          className={`tray-alert ${isWarningBanner ? "tray-alert--warning" : ""}`}
          role="alert"
          data-testid="tray-alert-banner"
        >
          <span className="alert-banner-text">{activeTrayAlert}</span>
          <button
            type="button"
            className="icon-btn icon-btn--ghost"
            data-testid="tray-alert-close-btn"
            aria-label="Dismiss tray alert"
            onClick={handleDismissTrayAlert}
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
                        <span
                          className="tray-row-name"
                          title={acc.email ? `${acc.name} (${acc.email})` : acc.name}
                        >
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

          {supportsAgySwitch ? (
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
                    const rowStatus = getAgyRowStatus(
                      acc,
                      snapshot.activeAntigravityAccountId,
                    );
                    const isActive = rowStatus === "active";
                    const isNeedsLogin = rowStatus === "needs-login";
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
                          <TrayAgyGlyph needsLogin={isNeedsLogin} isActive={isActive} />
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
          ) : null}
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
          onClick={() => runWindowControl({ action: "open_main" })}
        >
          <ExternalLink size={11} />
          <span>Open</span>
        </button>
        <button
          type="button"
          className="tray-footer-btn"
          data-testid="tray-quit-btn"
          onClick={() => runWindowControl({ action: "quit_app" })}
        >
          <span>Quit</span>
        </button>
      </footer>
    </div>
  );
}
