import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AppShell, type AlertBannerKind, type AlertBannerState } from "./components/AppShell";
import type { AgyLoginWatchState } from "./components/AgyModals";
import type { CodexLoginWatchState } from "./components/CodexModals";
import { SwitchDetailModal } from "./components/SwitchDetailModal";
import {
  AntigravityScreen,
  getNextAgyManualRefreshSeq,
} from "./screens/AntigravityScreen";
import { CodexScreen } from "./screens/CodexScreen";
import { DiagnosticsScreen } from "./screens/DiagnosticsScreen";
import { SettingsScreen } from "./screens/SettingsScreen";
import { TodayScreen } from "./screens/TodayScreen";
import { UsageScreen } from "./screens/UsageScreen";
import { api, extractErrorPayload, listenEvent } from "./tauri";
import type {
  AppSnapshot,
  AppTab,
  PlatformCapabilities,
  WindowControlAction,
} from "./types";
import {
  collectDismissedOnAlertClose,
  filterVisibleWarnings,
  formatFailoverToast,
  formatMsg,
  formatPrimeNowError,
  mapErrorToMessage,
  reconcileDismissedWarnings,
  redactSensitiveUiText,
} from "./utils/messages";
import {
  resolveOpsToastActivation,
  sendDesktopNotificationIfGranted,
} from "./utils/notifications";
import { mapOpsErrorToMessage } from "./utils/opsFormat";

function detectInitialPlatformCapabilities(): PlatformCapabilities {
  const platformSource =
    typeof navigator !== "undefined"
      ? `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`
      : "";
  const isMac = /\bMac/i.test(platformSource);
  if (isMac) {
    return {
      os: "macos",
      arch: "arm64",
      supportsCodex: true,
      supportsAgyLogin: true,
      supportsAgySwitch: false,
      supportsLaunchAtLogin: true,
      supportsNotifications: true,
      supportsCliUpdate: { codex: false, agy: false },
      usesNativeWindowControls: true,
    };
  }
  return {
    os: "windows",
    arch: /\b(arm64|aarch64)\b/i.test(platformSource) ? "arm64" : "x64",
    supportsCodex: true,
    supportsAgyLogin: true,
    supportsAgySwitch: true,
    supportsLaunchAtLogin: true,
    supportsNotifications: true,
    supportsCliUpdate: { codex: true, agy: true },
    usesNativeWindowControls: false,
  };
}

const EMPTY_SNAPSHOT: AppSnapshot = {
  codexAccounts: [],
  antigravityAccounts: [],
  activeAntigravityAccountId: null,
  enabledPoolCount: 0,
  totalCodexCount: 0,
  proxyConfig: {
    bindHost: "127.0.0.1",
    allowLan: false,
    port: 8783,
    maxBodyBytes: 67_108_864,
    failoverRemainingPct: 5,
    keyPrefix: "aisw_",
    keyLast4: "0000",
    extraKeys: [],
  },
  proxyStatus: {
    state: "stopped",
    baseUrl: "http://127.0.0.1:8783/v1",
    lanBaseUrls: [],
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
  orphanSummary: {
    count: 0,
    totalSizeBytes: 0,
    totalSizeLabel: "0 B",
  },
  warnings: [],
  platformCapabilities: detectInitialPlatformCapabilities(),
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
  const [opsAlertCount, setOpsAlertCount] = useState(0);
  const [focusedOpsAlertId, setFocusedOpsAlertId] = useState<string | null>(null);
  const [todayRefreshTick, setTodayRefreshTick] = useState(0);
  const [usageRefreshTick, setUsageRefreshTick] = useState(0);
  const [agyManualRefreshSeq, setAgyManualRefreshSeq] = useState(0);
  const [opsUnauthorized, setOpsUnauthorized] = useState(false);
  const [pendingScheduleAccountId, setPendingScheduleAccountId] = useState<string | null>(
    null,
  );
  const [diagnosticsModal, setDiagnosticsModal] = useState<{
    accountId: string | null;
    triggerEl: HTMLElement | null;
  } | null>(null);
  const [switchDetailModal, setSwitchDetailModal] = useState<{
    switchId: string;
    triggerEl: HTMLElement | null;
  } | null>(null);

  const alertTimerRef = useRef<number | null>(null);
  const alertSeqRef = useRef(0);
  const snapshotSeqRef = useRef(0);
  const opsBadgeSeqRef = useRef(0);
  const toastActivationSeqRef = useRef(0);
  const opsUnauthorizedRef = useRef(false);
  const initialFocusDoneRef = useRef(false);
  const activeTabRef = useRef<AppTab>(activeTab);
  activeTabRef.current = activeTab;
  const activeAlertRef = useRef<AlertBannerState | null>(activeAlert);
  activeAlertRef.current = activeAlert;
  const snapshotWarningsRef = useRef<string[]>(snapshot.warnings);
  snapshotWarningsRef.current = snapshot.warnings;

  useEffect(() => {
    setDismissedWarnings((prev) =>
      reconcileDismissedWarnings(prev, snapshot.warnings),
    );
  }, [snapshot.warnings]);

  const platformOsRef = useRef(snapshot.platformCapabilities.os);
  platformOsRef.current = snapshot.platformCapabilities.os;
  const agyPendingIdRef = useRef<string | null>(null);
  agyPendingIdRef.current = agyLoginWatch?.pendingId ?? null;

  const updateAgyLoginWatch = useCallback(
    (
      updater:
        | AgyLoginWatchState
        | null
        | ((prev: AgyLoginWatchState | null) => AgyLoginWatchState | null),
    ) => {
      if (typeof updater === "function") {
        setAgyLoginWatch((prev) => {
          const next = updater(prev);
          agyPendingIdRef.current = next?.pendingId ?? null;
          return next;
        });
      } else {
        agyPendingIdRef.current = updater?.pendingId ?? null;
        setAgyLoginWatch(updater);
      }
    },
    [],
  );

  const consumeAgyManualRefresh = useCallback(() => {
    setAgyManualRefreshSeq(0);
  }, []);

  const clearAlertTimer = useCallback(() => {
    if (alertTimerRef.current !== null) {
      window.clearTimeout(alertTimerRef.current);
      alertTimerRef.current = null;
    }
  }, []);

  const showAlert = useCallback(
    (message: string, kind: AlertBannerKind, persistent = false) => {
      const safeMessage = redactSensitiveUiText(message);
      if (!safeMessage.trim()) return;
      clearAlertTimer();
      alertSeqRef.current += 1;
      const id = `alert-${alertSeqRef.current}`;
      setActiveAlert({ id, kind, message: safeMessage, persistent });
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
    const closing = activeAlertRef.current;
    if (closing) {
      setDismissedWarnings((prev) =>
        collectDismissedOnAlertClose(
          prev,
          closing.message,
          snapshotWarningsRef.current,
        ),
      );
    }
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
    snapshotSeqRef.current += 1;
    setSnapshot(next);
  }, []);

  const patchSnapshot = useCallback(
    (updater: (prev: AppSnapshot) => AppSnapshot) => {
      snapshotSeqRef.current += 1;
      setSnapshot((prev) => updater(prev));
    },
    [],
  );

  const handleOpsUnauthorized = useCallback(() => {
    opsUnauthorizedRef.current = true;
    toastActivationSeqRef.current += 1;
    opsBadgeSeqRef.current += 1;
    setOpsUnauthorized(true);
    setOpsAlertCount(0);
    setFocusedOpsAlertId(null);
    setPendingScheduleAccountId(null);
    setDiagnosticsModal(null);
    setSwitchDetailModal(null);
    showAlert(
      mapOpsErrorToMessage({
        code: "ERR_UNAUTHORIZED",
        message: "Unauthorized window",
      }),
      "error",
      true,
    );
  }, [showAlert]);

  const handleTodayAlertsCountChange = useCallback((count: number) => {
    if (opsUnauthorizedRef.current) return;
    opsBadgeSeqRef.current += 1;
    setOpsAlertCount(count);
  }, []);

  const syncOpsAlertBadge = useCallback(async () => {
    if (opsUnauthorizedRef.current) return;
    const seq = ++opsBadgeSeqRef.current;
    try {
      const today = await api.getToday();
      if (opsBadgeSeqRef.current !== seq || opsUnauthorizedRef.current) return;
      setOpsAlertCount(today.alerts.length);
    } catch (err: unknown) {
      if (opsBadgeSeqRef.current !== seq || opsUnauthorizedRef.current) return;
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        handleOpsUnauthorized();
      }
    }
  }, [handleOpsUnauthorized]);

  useEffect(() => {
    let mounted = true;
    const unlisteners: Array<() => void> = [];
    const seqBeforeStart = snapshotSeqRef.current;

    const initialize = async () => {
      const results = await Promise.allSettled([
        listenEvent("snapshot-changed", (nextSnap) => {
          if (!mounted) return;
          snapshotSeqRef.current += 1;
          setSnapshot(nextSnap);
          if (opsUnauthorizedRef.current) return;
          setTodayRefreshTick((v) => v + 1);
          if (activeTabRef.current !== "today") {
            void syncOpsAlertBadge();
          }
        }),
        listenEvent("auto-switched", (event) => {
          if (mounted) {
            const msg = formatFailoverToast(event);
            showAlert(msg, "info", false);
            void sendDesktopNotificationIfGranted("AI Switcher", msg);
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
            showAlert(redactSensitiveUiText(event.message), "info", false);
          } else {
            showAlert(formatPrimeNowError(event.message), "error", true);
          }
        }),
        listenEvent("codex-login-done", (event) => {
          if (!mounted) return;
          setCodexLoginWatch((prev) => {
            if (!prev || prev.pendingId !== event.pendingId) {
              return prev;
            }
            if (event.status === "success" || event.status === "cancelled") {
              return null;
            }
            return {
              ...prev,
              status: "error",
              errorMessage: mapErrorToMessage(
                "codex_login_done",
                {
                  code: event.errorCode ?? "ERR_UPSTREAM",
                  message: event.message,
                },
                { platformOs: platformOsRef.current },
              ),
            };
          });
        }),
        listenEvent("agy-login-done", (event) => {
          if (!mounted) return;
          const matchesPending = agyPendingIdRef.current === event.pendingId;
          setAgyManualRefreshSeq((seq) =>
            getNextAgyManualRefreshSeq(seq, matchesPending, event.status),
          );
          setAgyLoginWatch((prev) => {
            if (!prev || prev.pendingId !== event.pendingId) {
              return prev;
            }
            if (event.status === "success" || event.status === "cancelled") {
              agyPendingIdRef.current = null;
              return null;
            }
            return {
              ...prev,
              status: "error",
              previousAccountId:
                event.previousAccountId ?? prev.previousAccountId,
              errorMessage: mapErrorToMessage(
                "agy_login_done",
                {
                  code: event.errorCode ?? "ERR_UPSTREAM",
                  message: event.message,
                },
                { platformOs: platformOsRef.current },
              ),
            };
          });
        }),
        listenEvent("navigate-tab", (event) => {
          if (!mounted) return;
          toastActivationSeqRef.current += 1;
          setActiveTab(event.tab);
          setFocusedAgyAccountId(
            event.tab === "antigravity" ? event.focusAccountId : null,
          );
          setFocusedOpsAlertId(null);
        }),
        listenEvent("ops-changed", (event) => {
          if (!mounted || opsUnauthorizedRef.current) return;
          if (event.area === "today") {
            setTodayRefreshTick((v) => v + 1);
            if (activeTabRef.current !== "today") {
              void syncOpsAlertBadge();
            }
          } else if (event.area === "usage") {
            setUsageRefreshTick((v) => v + 1);
          }
        }),
        listenEvent("ops-toast-activated", (event) => {
          if (!mounted || opsUnauthorizedRef.current) return;
          const activationSeq = ++toastActivationSeqRef.current;
          void resolveOpsToastActivation({
            alertId: event.alertId,
            openMain: () => api.windowControl({ action: "open_main" }),
            fetchToday: () => api.getToday(),
            onSelectToday: () => {
              if (
                !mounted ||
                opsUnauthorizedRef.current ||
                toastActivationSeqRef.current !== activationSeq
              ) {
                return;
              }
              setActiveTab("today");
              setDiagnosticsModal(null);
              setSwitchDetailModal(null);
            },
            onFocusAlert: (id) => {
              if (
                !mounted ||
                opsUnauthorizedRef.current ||
                toastActivationSeqRef.current !== activationSeq
              ) {
                return;
              }
              setFocusedOpsAlertId(id);
              setTodayRefreshTick((v) => v + 1);
            },
            onUnauthorized: () => {
              if (!mounted || toastActivationSeqRef.current !== activationSeq) {
                return;
              }
              handleOpsUnauthorized();
            },
          });
        }),
      ]);

      for (const result of results) {
        if (result.status === "fulfilled") {
          if (!mounted) {
            result.value();
          } else {
            unlisteners.push(result.value);
          }
        }
      }

      if (!mounted) {
        return;
      }

      const failedListener = results.find(
        (result): result is PromiseRejectedResult => result.status === "rejected",
      );
      if (failedListener) {
        showAlert(
          mapErrorToMessage("generic", extractErrorPayload(failedListener.reason)),
          "error",
          true,
        );
      }

      try {
        const initial = await api.loadSnapshot();
        if (mounted && snapshotSeqRef.current === seqBeforeStart) {
          snapshotSeqRef.current += 1;
          setSnapshot(initial);
          void syncOpsAlertBadge();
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
    };

    void initialize();

    return () => {
      mounted = false;
      clearAlertTimer();
      unlisteners.forEach((fn) => fn());
    };
  }, [clearAlertTimer, handleOpsUnauthorized, showAlert, syncOpsAlertBadge]);

  useEffect(() => {
    const handleFocus = () => {
      if (opsUnauthorizedRef.current) return;
      if (activeTabRef.current === "today") {
        setTodayRefreshTick((v) => v + 1);
      } else if (activeTabRef.current === "usage") {
        setUsageRefreshTick((v) => v + 1);
      } else {
        void syncOpsAlertBadge();
      }
    };
    window.addEventListener("focus", handleFocus);
    return () => window.removeEventListener("focus", handleFocus);
  }, [syncOpsAlertBadge]);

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
    () =>
      filterVisibleWarnings(
        snapshot.warnings,
        dismissedWarnings,
        activeAlert?.message ?? null,
      ),
    [snapshot.warnings, dismissedWarnings, activeAlert?.message],
  );

  const handleTriggerCodexRelogin = useCallback(
    async (accountId: string, triggerEl?: HTMLElement | null) => {
      const target = snapshot.codexAccounts.find((a) => a.id === accountId);
      if (!target) {
        showAlert("Tài khoản mục tiêu không còn tồn tại.", "warning", false);
        return;
      }
      setActiveTab("codex");
      toastActivationSeqRef.current += 1;
      setFocusedOpsAlertId(null);
      try {
        const started = await api.startCodexLogin({
          mode: "relogin",
          accountId: target.id,
        });
        setCodexLoginWatch({
          status: "pending",
          pendingId: started.pendingId,
          mode: "relogin",
          name: target.name,
          accountId: target.id,
          returnFocusElement: triggerEl ?? null,
        });
      } catch (err: unknown) {
        showAlert(
          mapErrorToMessage("codex_login", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    },
    [showAlert, snapshot.codexAccounts],
  );

  return (
    <AppShell
      snapshot={snapshot}
      activeTab={activeTab}
      onSelectTab={(tab) => {
        toastActivationSeqRef.current += 1;
        setActiveTab(tab);
        if (tab !== "antigravity") {
          setFocusedAgyAccountId(null);
        }
        if (tab !== "today") {
          setFocusedOpsAlertId(null);
        }
      }}
      onWindowControl={handleWindowControl}
      activeAlert={activeAlert}
      onDismissActiveAlert={dismissActiveAlert}
      visibleWarnings={visibleWarnings}
      onDismissWarning={dismissWarning}
      opsAlertCount={opsAlertCount}
    >
      {activeTab === "today" ? (
        <TodayScreen
          snapshot={snapshot}
          refreshTick={todayRefreshTick}
          focusedAlertId={focusedOpsAlertId}
          hasExternalModal={Boolean(diagnosticsModal || switchDetailModal)}
          opsUnauthorized={opsUnauthorized}
          onConsumeFocusedAlert={() => setFocusedOpsAlertId(null)}
          initialScheduleAccountId={pendingScheduleAccountId}
          onConsumeInitialScheduleAccount={() => setPendingScheduleAccountId(null)}
          onOpenDiagnostics={(accountId, triggerEl) => {
            if (opsUnauthorizedRef.current) return;
            setDiagnosticsModal({
              accountId: accountId ?? null,
              triggerEl: triggerEl ?? null,
            });
          }}
          onOpenSwitchDetail={(switchId, triggerEl) => {
            if (opsUnauthorizedRef.current) return;
            setSwitchDetailModal({ switchId, triggerEl: triggerEl ?? null });
          }}
          onTriggerCodexRelogin={(accountId, triggerEl) =>
            void handleTriggerCodexRelogin(accountId, triggerEl)
          }
          onNavigateTab={(tab) => {
            toastActivationSeqRef.current += 1;
            if (tab !== "today") {
              setFocusedOpsAlertId(null);
            }
            setActiveTab(tab);
          }}
          onCommitSnapshot={commitSnapshot}
          onAlertsCountChange={handleTodayAlertsCountChange}
          onUnauthorized={handleOpsUnauthorized}
        />
      ) : activeTab === "usage" ? (
        <UsageScreen
          snapshot={snapshot}
          refreshTick={usageRefreshTick}
          opsUnauthorized={opsUnauthorized}
          onOpenSwitchDetail={(switchId, triggerEl) => {
            if (opsUnauthorizedRef.current) return;
            setSwitchDetailModal({ switchId, triggerEl: triggerEl ?? null });
          }}
          onUnauthorized={handleOpsUnauthorized}
        />
      ) : activeTab === "codex" ? (
        <CodexScreen
          snapshot={snapshot}
          isLoading={isLoading}
          primingAccountId={primingAccountId}
          setPrimingAccountId={setPrimingAccountId}
          loginWatch={codexLoginWatch}
          setLoginWatch={setCodexLoginWatch}
          opsUnauthorized={opsUnauthorized}
          onOpsUnauthorized={handleOpsUnauthorized}
          onCommitSnapshot={commitSnapshot}
          onPatchSnapshot={patchSnapshot}
          onShowAlert={showAlert}
          onOpenSchedule={(account) => {
            if (opsUnauthorizedRef.current) return;
            toastActivationSeqRef.current += 1;
            setPendingScheduleAccountId(account.id);
            setActiveTab("today");
          }}
        />
      ) : activeTab === "antigravity" ? (
        <AntigravityScreen
          snapshot={snapshot}
          isLoading={isLoading}
          focusedAccountId={focusedAgyAccountId}
          onClearFocusAccount={handleClearFocusAccount}
          loginWatch={agyLoginWatch}
          setLoginWatch={updateAgyLoginWatch}
          manualStatusRefreshSeq={agyManualRefreshSeq}
          onConsumeManualStatusRefresh={consumeAgyManualRefresh}
          opsUnauthorized={opsUnauthorized}
          onOpsUnauthorized={handleOpsUnauthorized}
          onCommitSnapshot={commitSnapshot}
          onShowAlert={showAlert}
        />
      ) : (
        <SettingsScreen
          snapshot={snapshot}
          opsUnauthorized={opsUnauthorized}
          onOpsUnauthorized={handleOpsUnauthorized}
          onCommitSnapshot={commitSnapshot}
          onPatchSnapshot={patchSnapshot}
          onShowAlert={showAlert}
          onOpenDiagnostics={(triggerEl) => {
            if (opsUnauthorizedRef.current) return;
            setDiagnosticsModal({ accountId: null, triggerEl: triggerEl ?? null });
          }}
        />
      )}

      {diagnosticsModal && !opsUnauthorized ? (
        <DiagnosticsScreen
          accounts={snapshot.codexAccounts}
          platformOs={snapshot.platformCapabilities?.os}
          initialAccountId={diagnosticsModal.accountId}
          returnFocusElement={diagnosticsModal.triggerEl}
          opsUnauthorized={opsUnauthorized}
          onUnauthorized={handleOpsUnauthorized}
          onClose={() => setDiagnosticsModal(null)}
        />
      ) : null}

      {switchDetailModal && !opsUnauthorized ? (
        <SwitchDetailModal
          switchId={switchDetailModal.switchId}
          accounts={snapshot.codexAccounts}
          returnFocusElement={switchDetailModal.triggerEl}
          onNotFound={() => {
            setTodayRefreshTick((v) => v + 1);
            setUsageRefreshTick((v) => v + 1);
          }}
          onUnauthorized={handleOpsUnauthorized}
          onClose={() => setSwitchDetailModal(null)}
        />
      ) : null}
    </AppShell>
  );
}
