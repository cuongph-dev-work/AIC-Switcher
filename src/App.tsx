import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AppShell, type AlertBannerKind, type AlertBannerState } from "./components/AppShell";
import type { AgyLoginWatchState } from "./components/AgyModals";
import type { CodexLoginWatchState } from "./components/CodexModals";
import { AntigravityScreen } from "./screens/AntigravityScreen";
import { CodexScreen } from "./screens/CodexScreen";
import { SettingsScreen } from "./screens/SettingsScreen";
import { api, extractErrorPayload, listenEvent } from "./tauri";
import type { AppSnapshot, AppTab, WindowControlAction } from "./types";
import {
  MESSAGES,
  filterVisibleWarnings,
  formatFailoverToast,
  formatMsg,
  formatPrimeNowError,
  mapErrorToMessage,
} from "./utils/messages";

const EMPTY_SNAPSHOT: AppSnapshot = {
  codexAccounts: [],
  antigravityAccounts: [],
  activeAntigravityAccountId: null,
  enabledPoolCount: 0,
  totalCodexCount: 0,
  proxyConfig: {
    bindHost: "127.0.0.1",
    port: 8783,
    maxBodyBytes: 67_108_864,
    failoverRemainingPct: 5,
    keyPrefix: "aisw_",
    keyLast4: "0000",
  },
  proxyStatus: {
    state: "stopped",
    baseUrl: "http://127.0.0.1:8783/v1",
    servingAccountId: null,
    servingAccountName: null,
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
      detected: false,
      version: null,
      source: "default",
    },
    antigravity: {
      toolId: "antigravity",
      binaryPath: null,
      defaultConfigDir: null,
      detected: false,
      version: null,
      source: "default",
    },
  },
  orphanSummary: {
    count: 0,
    totalSizeBytes: 0,
    totalSizeLabel: "0 B",
  },
  warnings: [],
};

export function App() {
  const [snapshot, setSnapshot] = useState<AppSnapshot>(EMPTY_SNAPSHOT);
  const [isLoading, setIsLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<AppTab>("codex");
  const [focusedAgyAccountId, setFocusedAgyAccountId] = useState<string | null>(
    null,
  );

  const [primingAccountId, setPrimingAccountId] = useState<string | null>(null);
  const [codexLoginWatch, setCodexLoginWatch] =
    useState<CodexLoginWatchState | null>(null);
  const [agyLoginWatch, setAgyLoginWatch] =
    useState<AgyLoginWatchState | null>(null);

  const [dismissedWarnings, setDismissedWarnings] = useState<Set<string>>(
    () => new Set(),
  );
  const [activeAlert, setActiveAlert] = useState<AlertBannerState | null>(null);
  const alertTimerRef = useRef<number | null>(null);
  const alertSeqRef = useRef(0);
  const initialFocusDoneRef = useRef(false);

  const clearAlertTimer = useCallback(() => {
    if (alertTimerRef.current !== null) {
      window.clearTimeout(alertTimerRef.current);
      alertTimerRef.current = null;
    }
  }, []);

  const showAlert = useCallback(
    (message: string, kind: AlertBannerKind, persistent = false) => {
      if (!message.trim()) return;
      clearAlertTimer();
      alertSeqRef.current += 1;
      const id = `alert-${alertSeqRef.current}`;
      setActiveAlert({ id, kind, message, persistent });
      if (!persistent) {
        alertTimerRef.current = window.setTimeout(() => {
          setActiveAlert((curr) => (curr?.id === id ? null : curr));
          alertTimerRef.current = null;
        }, 4000);
      }
    },
    [clearAlertTimer],
  );

  const dismissActiveAlert = useCallback(() => {
    clearAlertTimer();
    setActiveAlert(null);
  }, [clearAlertTimer]);

  const dismissWarning = useCallback((warningText: string) => {
    setDismissedWarnings((prev) => {
      const next = new Set(prev);
      next.add(warningText);
      return next;
    });
  }, []);

  const commitSnapshot = useCallback((next: AppSnapshot) => {
    setSnapshot(next);
  }, []);

  useEffect(() => {
    let mounted = true;
    const unlisteners: Array<() => void> = [];

    void (async () => {
      try {
        const initial = await api.loadSnapshot();
        if (mounted) {
          setSnapshot(initial);
        }
      } catch (err: unknown) {
        if (mounted) {
          showAlert(
            mapErrorToMessage("generic", extractErrorPayload(err)),
            "error",
            true,
          );
        }
      } finally {
        if (mounted) {
          setIsLoading(false);
        }
      }
    })();

    const registerListeners = async () => {
      const subs = await Promise.all([
        listenEvent("snapshot-changed", (nextSnap) => {
          if (mounted) {
            setSnapshot(nextSnap);
          }
        }),
        listenEvent("auto-switched", (event) => {
          if (mounted) {
            showAlert(formatFailoverToast(event), "info", false);
          }
        }),
        listenEvent("prime-now-done", (event) => {
          if (!mounted) return;
          setPrimingAccountId(null);
          if (event.kind === "success") {
            showAlert(
              formatMsg("MSG08", { accountName: event.accountName }),
              "success",
              false,
            );
          } else if (event.kind === "info") {
            showAlert(event.message, "info", false);
          } else {
            showAlert(formatPrimeNowError(event.message), "error", true);
          }
        }),
        listenEvent("codex-login-done", (event) => {
          if (!mounted) return;
          if (event.status === "success" || event.status === "cancelled") {
            setCodexLoginWatch(null);
            return;
          }
          setCodexLoginWatch((prev) =>
            prev
              ? {
                  ...prev,
                  status: "error",
                  errorMessage: event.message || MESSAGES.MSG19,
                }
              : null,
          );
        }),
        listenEvent("agy-login-done", (event) => {
          if (!mounted) return;
          if (event.status === "success" || event.status === "cancelled") {
            setAgyLoginWatch(null);
            return;
          }
          const resolvedMessage =
            event.errorCode === "ERR_CONFLICT"
              ? MESSAGES.MSG28
              : event.errorCode === "ERR_CREDENTIAL_STORE"
                ? MESSAGES.MSG17
                : event.message || MESSAGES.MSG19;
          setAgyLoginWatch((prev) =>
            prev
              ? {
                  ...prev,
                  status: "error",
                  previousAccountId:
                    event.previousAccountId ?? prev.previousAccountId,
                  errorMessage: resolvedMessage,
                }
              : null,
          );
        }),
        listenEvent("navigate-tab", (event) => {
          if (!mounted) return;
          setActiveTab(event.tab);
          setFocusedAgyAccountId(
            event.tab === "antigravity" ? event.focusAccountId : null,
          );
        }),
      ]);

      if (!mounted) {
        subs.forEach((fn) => fn());
      } else {
        unlisteners.push(...subs);
      }
    };

    void registerListeners();

    return () => {
      mounted = false;
      clearAlertTimer();
      unlisteners.forEach((fn) => fn());
    };
  }, [clearAlertTimer, showAlert]);

  useEffect(() => {
    if (!isLoading && !initialFocusDoneRef.current) {
      initialFocusDoneRef.current = true;
      const navCodex = document.querySelector<HTMLElement>(
        '[data-testid="nav-codex-btn"]',
      );
      navCodex?.focus();
    }
  }, [isLoading]);

  const handleWindowControl = useCallback((action: WindowControlAction) => {
    void api.windowControl({ action }).catch(() => {
      // Ignore non-fatal window control errors in browser preview
    });
  }, []);

  const handleClearFocusAccount = useCallback(() => {
    setFocusedAgyAccountId(null);
  }, []);

  const visibleWarnings = useMemo(
    () => filterVisibleWarnings(snapshot.warnings, dismissedWarnings),
    [snapshot.warnings, dismissedWarnings],
  );

  return (
    <AppShell
      snapshot={snapshot}
      activeTab={activeTab}
      onSelectTab={(tab) => {
        setActiveTab(tab);
        if (tab !== "antigravity") {
          setFocusedAgyAccountId(null);
        }
      }}
      onWindowControl={handleWindowControl}
      activeAlert={activeAlert}
      onDismissActiveAlert={dismissActiveAlert}
      visibleWarnings={visibleWarnings}
      onDismissWarning={dismissWarning}
    >
      {activeTab === "codex" ? (
        <CodexScreen
          snapshot={snapshot}
          isLoading={isLoading}
          primingAccountId={primingAccountId}
          setPrimingAccountId={setPrimingAccountId}
          loginWatch={codexLoginWatch}
          setLoginWatch={setCodexLoginWatch}
          onCommitSnapshot={commitSnapshot}
          onShowAlert={showAlert}
        />
      ) : activeTab === "antigravity" ? (
        <AntigravityScreen
          snapshot={snapshot}
          isLoading={isLoading}
          focusedAccountId={focusedAgyAccountId}
          onClearFocusAccount={handleClearFocusAccount}
          loginWatch={agyLoginWatch}
          setLoginWatch={setAgyLoginWatch}
          onCommitSnapshot={commitSnapshot}
          onShowAlert={showAlert}
        />
      ) : (
        <SettingsScreen
          snapshot={snapshot}
          onCommitSnapshot={commitSnapshot}
          onShowAlert={showAlert}
        />
      )}
    </AppShell>
  );
}
