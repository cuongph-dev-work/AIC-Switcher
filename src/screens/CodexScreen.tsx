import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type DragEvent,
  type KeyboardEvent,
  type SetStateAction,
} from "react";
import { Plus, RefreshCw } from "lucide-react";
import type { AlertBannerKind } from "../components/AppShell";
import {
  AddCodexModal,
  CodexDeleteModal,
  CodexLoginWatchModal,
  CodexRenameModal,
  RotateKeyModal,
  WeeklyLockModal,
  type CodexAddMode,
  type CodexLoginWatchState,
} from "../components/CodexModals";
import { CodexQueueRow } from "../components/CodexQueueRow";
import { ProxyControlDeck } from "../components/ProxyControlDeck";
import { ProxyKeysModal } from "../components/ProxyKeysModal";
import { api, extractErrorPayload } from "../tauri";
import type {
  AppSnapshot,
  CodexAccount,
  FailoverThreshold,
  StartCodexLoginRequest,
} from "../types";
import { copyTextToClipboard } from "../utils/mainWindowPlugins";
import {
  MESSAGES,
  mapErrorToMessage,
  redactSensitiveUiText,
} from "../utils/messages";
import { getCodexClockTickIntervalMs } from "../utils/quota";
import { useRowActionMenu } from "../utils/useRowActionMenu";
import { validateFailoverPct, validatePoolEnable } from "../utils/validation";

interface CodexScreenProps {
  snapshot: AppSnapshot;
  isLoading: boolean;
  primingAccountId: string | null;
  setPrimingAccountId: (id: string | null) => void;
  loginWatch: CodexLoginWatchState | null;
  setLoginWatch: Dispatch<SetStateAction<CodexLoginWatchState | null>>;
  opsUnauthorized?: boolean;
  onOpsUnauthorized?: () => void;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onPatchSnapshot: (updater: (prev: AppSnapshot) => AppSnapshot) => void;
  onShowAlert: (message: string, kind: AlertBannerKind, persistent?: boolean) => void;
  onOpenSchedule?: (account: CodexAccount) => void;
}

type ActiveModal =
  | {
      kind: "add";
      mode: CodexAddMode;
      defaultName: string;
      triggerEl: HTMLElement | null;
    }
  | {
      kind: "weekly_lock";
      account: CodexAccount;
      triggerEl: HTMLElement | null;
    }
  | {
      kind: "rename";
      account: CodexAccount;
      triggerEl: HTMLElement | null;
    }
  | {
      kind: "delete";
      account: CodexAccount;
      triggerEl: HTMLElement | null;
    }
  | { kind: "rotate_key"; triggerEl: HTMLElement | null }
  | { kind: "proxy_keys"; triggerEl: HTMLElement | null }
  | null;

export function CodexScreen({
  snapshot,
  isLoading,
  primingAccountId,
  setPrimingAccountId,
  loginWatch,
  setLoginWatch,
  opsUnauthorized = false,
  onOpsUnauthorized,
  onCommitSnapshot,
  onPatchSnapshot,
  onShowAlert,
  onOpenSchedule,
}: CodexScreenProps) {
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [togglingProxy, setTogglingProxy] = useState(false);
  const [startingLogin, setStartingLogin] = useState(false);
  const [reordering, setReordering] = useState(false);
  const [togglingPoolIds, setTogglingPoolIds] = useState<Set<string>>(
    () => new Set(),
  );
  const platformOs = snapshot.platformCapabilities.os;

  const mountedRef = useRef(true);
  const copyKeyInFlightRef = useRef(false);

  const refreshAllInFlightRef = useRef(false);
  const refreshSingleInFlightRef = useRef(false);
  const toggleProxyInFlightRef = useRef(false);
  const startingLoginRef = useRef(false);
  const primeInFlightRef = useRef(false);
  const failoverInFlightRef = useRef(false);
  const failoverSeqRef = useRef(0);
  const reorderInFlightRef = useRef(false);
  const reorderSeqRef = useRef(0);
  const togglingPoolIdsRef = useRef(new Set<string>());
  const poolToggleSeqRef = useRef<Record<string, number>>({});

  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const modalBusyRef = useRef(false);
  const modalSeqRef = useRef(0);

  const [loginWatchBusy, setLoginWatchBusy] = useState(false);
  const loginWatchBusyRef = useRef(false);

  const {
    openMenuId,
    menuContainerRef,
    closeMenu,
    toggleMenu,
    registerMenuButton,
    getMenuButton,
  } = useRowActionMenu();

  const [draggedId, setDraggedId] = useState<string | null>(null);
  const [dragOverId, setDragOverId] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const sortedAccounts = useMemo(
    () => [...snapshot.codexAccounts].sort((a, b) => a.order - b.order),
    [snapshot.codexAccounts],
  );

  const hasCoolingAccount = useMemo(
    () => sortedAccounts.some((acc) => acc.runtimeState === "coolingDown"),
    [sortedAccounts],
  );
  const clockIntervalMs = getCodexClockTickIntervalMs(
    sortedAccounts.length,
    hasCoolingAccount,
  );
  const codexRefreshKey = useMemo(
    () =>
      sortedAccounts
        .map(
          (a) =>
            `${a.id}:${a.quota?.updatedAt ?? ""}:${a.quota?.fiveHour.resetAt ?? ""}:${a.quota?.weekly.resetAt ?? ""}:${a.runtimeState}:${a.cooldownUntil ?? ""}`,
        )
        .join("|"),
    [sortedAccounts],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    setNowMs(Date.now());
  }, [codexRefreshKey]);

  useEffect(() => {
    if (clockIntervalMs == null) return;
    const id = window.setInterval(() => setNowMs(Date.now()), clockIntervalMs);
    return () => window.clearInterval(id);
  }, [clockIntervalMs]);

  const handleRefreshAll = async () => {
    if (refreshAllInFlightRef.current) return;
    refreshAllInFlightRef.current = true;
    setRefreshingAll(true);
    try {
      const next = await api.refreshAllQuotas({ toolId: "codex", force: true });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      onShowAlert(mapErrorToMessage("refresh_all", payload), "error", true);
    } finally {
      refreshAllInFlightRef.current = false;
      if (mountedRef.current) {
        setRefreshingAll(false);
      }
    }
  };

  const handleToggleProxy = async () => {
    if (toggleProxyInFlightRef.current) return;
    toggleProxyInFlightRef.current = true;
    setTogglingProxy(true);
    const shouldStart = snapshot.proxyStatus.state !== "running";
    try {
      const next = shouldStart
        ? await api.startCodexProxy()
        : await api.stopCodexProxy();
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      onShowAlert(
        mapErrorToMessage("proxy_toggle", payload, {
          port: snapshot.proxyConfig.port,
          platformOs,
        }),
        "error",
        true,
      );
      try {
        onCommitSnapshot(await api.getSnapshot());
      } catch {
        // Ignore follow-up snapshot error
      }
    } finally {
      toggleProxyInFlightRef.current = false;
      if (mountedRef.current) {
        setTogglingProxy(false);
      }
    }
  };

  const handleSetFailover = async (pct: FailoverThreshold) => {
    const chk = validateFailoverPct(pct);
    if (!chk.ok) {
      onShowAlert(chk.message, "error", true);
      return;
    }
    const previousPct = snapshot.proxyConfig.failoverRemainingPct;
    if (failoverInFlightRef.current || chk.value === previousPct) {
      return;
    }
    failoverInFlightRef.current = true;
    const reqSeq = ++failoverSeqRef.current;

    onPatchSnapshot((prev) => ({
      ...prev,
      proxyConfig: { ...prev.proxyConfig, failoverRemainingPct: chk.value },
    }));

    try {
      const next = await api.setProxyFailoverThreshold({
        failoverRemainingPct: chk.value,
      });
      if (failoverSeqRef.current === reqSeq) {
        onCommitSnapshot(next);
      }
    } catch (err: unknown) {
      if (failoverSeqRef.current === reqSeq) {
        onPatchSnapshot((prev) => ({
          ...prev,
          proxyConfig: {
            ...prev.proxyConfig,
            failoverRemainingPct: previousPct,
          },
        }));
        onShowAlert(
          mapErrorToMessage("proxy_failover", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      failoverInFlightRef.current = false;
    }
  };

  const handleCopyEndpoint = async () => {
    const endpoint = `http://127.0.0.1:${snapshot.proxyConfig.port}/v1`;
    try {
      await copyTextToClipboard(endpoint);
      onShowAlert(MESSAGES.MSG05, "success");
    } catch {
      onShowAlert("Failed to copy Proxy Endpoint to clipboard.", "error", true);
    }
  };

  const handleCopyLanEndpoint = async () => {
    const lanUrl = snapshot.proxyStatus.lanBaseUrls[0];
    if (!lanUrl) return;
    try {
      await copyTextToClipboard(lanUrl);
      onShowAlert(MESSAGES.MSG39, "success");
    } catch {
      onShowAlert("Failed to copy LAN Endpoint to clipboard.", "error", true);
    }
  };

  const handleCopyKey = async () => {
    if (copyKeyInFlightRef.current) return;
    copyKeyInFlightRef.current = true;
    try {
      let secret: string;
      try {
        const res = await api.revealProxyApiKey();
        secret = res.secret;
      } catch (err: unknown) {
        const payload = extractErrorPayload(err);
        if (payload.code === "ERR_UNAUTHORIZED") {
          onOpsUnauthorized?.();
          return;
        }
        onShowAlert(
          mapErrorToMessage("proxy_key", payload, { platformOs }),
          "error",
          true,
        );
        return;
      }

      try {
        await copyTextToClipboard(secret);
        onShowAlert(MESSAGES.MSG06, "success");
      } catch {
        onShowAlert("Failed to copy API Key to clipboard.", "error", true);
      }
    } finally {
      copyKeyInFlightRef.current = false;
    }
  };

  const startLoginFlow = async (
    req: StartCodexLoginRequest,
    returnFocusElement: HTMLElement | null,
    fromAddModal = false,
  ): Promise<boolean> => {
    if (startingLoginRef.current) return false;
    startingLoginRef.current = true;
    setStartingLogin(true);
    try {
      const started = await api.startCodexLogin(req);
      if (mountedRef.current) {
        setActiveModal(null);
        setModalError(null);
      }
      setLoginWatch({
        status: "pending",
        pendingId: started.pendingId,
        mode: req.mode,
        name: req.name,
        accountId: req.accountId,
        returnFocusElement,
      });
      return true;
    } catch (err: unknown) {
      const msg = mapErrorToMessage("codex_login", extractErrorPayload(err), {
        platformOs,
      });
      if (fromAddModal && mountedRef.current) {
        setModalError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
      return false;
    } finally {
      startingLoginRef.current = false;
      if (mountedRef.current) {
        setStartingLogin(false);
      }
    }
  };

  const handleAddSubmit = async (mode: CodexAddMode, name: string) => {
    if (modalBusyRef.current) return;
    modalBusyRef.current = true;
    const seq = ++modalSeqRef.current;
    const triggerEl = activeModal?.kind === "add" ? activeModal.triggerEl : null;
    setModalBusy(true);
    setModalError(null);
    try {
      if (mode === "import_default") {
        const next = await api.importDefaultCodexAccount({ name });
        if (modalSeqRef.current === seq) {
          onCommitSnapshot(next);
          if (mountedRef.current) {
            setActiveModal(null);
          }
        }
      } else {
        await startLoginFlow({ mode: "new_profile", name }, triggerEl, true);
      }
    } catch (err: unknown) {
      if (modalSeqRef.current === seq) {
        const msg = mapErrorToMessage("import_default", extractErrorPayload(err), {
          platformOs,
        });
        if (mountedRef.current) {
          setModalError(msg);
        } else {
          onShowAlert(msg, "error", true);
        }
      }
    } finally {
      if (modalSeqRef.current === seq) {
        modalBusyRef.current = false;
        if (mountedRef.current) {
          setModalBusy(false);
        }
      }
    }
  };

  const handleReorderIds = async (orderedAccountIds: string[]) => {
    if (reorderInFlightRef.current) return;
    reorderInFlightRef.current = true;
    setReordering(true);
    const reqSeq = ++reorderSeqRef.current;

    const previousOrderById = new Map(
      snapshot.codexAccounts.map((acc) => [acc.id, acc.order]),
    );
    const nextOrderById = new Map(
      orderedAccountIds.map((id, idx) => [id, idx + 1]),
    );

    onPatchSnapshot((prev) => ({
      ...prev,
      codexAccounts: prev.codexAccounts.map((acc) => {
        const nextOrder = nextOrderById.get(acc.id);
        return nextOrder !== undefined ? { ...acc, order: nextOrder } : acc;
      }),
    }));

    try {
      const next = await api.reorderCodexQueue({ orderedAccountIds });
      if (reorderSeqRef.current === reqSeq) {
        onCommitSnapshot(next);
      }
    } catch (err: unknown) {
      if (reorderSeqRef.current === reqSeq) {
        onPatchSnapshot((prev) => ({
          ...prev,
          codexAccounts: prev.codexAccounts.map((acc) => {
            const prevOrder = previousOrderById.get(acc.id);
            return prevOrder !== undefined ? { ...acc, order: prevOrder } : acc;
          }),
        }));
        onShowAlert(
          mapErrorToMessage("codex_reorder", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      reorderInFlightRef.current = false;
      if (mountedRef.current) {
        setReordering(false);
      }
    }
  };

  const moveRowByDelta = (accountId: string, delta: -1 | 1) => {
    if (reorderInFlightRef.current) return;
    const ids = sortedAccounts.map((a) => a.id);
    const idx = ids.indexOf(accountId);
    const targetIdx = idx + delta;
    if (idx < 0 || targetIdx < 0 || targetIdx >= ids.length) return;
    const nextIds = [...ids];
    const [moved] = nextIds.splice(idx, 1);
    nextIds.splice(targetIdx, 0, moved);
    void handleReorderIds(nextIds);
  };

  const handleReorderKeyDown = (
    e: KeyboardEvent<HTMLElement>,
    accountId: string,
  ) => {
    if (!e.altKey) return;
    if (e.key === "ArrowUp") {
      e.preventDefault();
      moveRowByDelta(accountId, -1);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      moveRowByDelta(accountId, 1);
    }
  };

  const handleDropOnRow = (e: DragEvent<HTMLDivElement>, targetId: string) => {
    e.preventDefault();
    const sourceId = draggedId || e.dataTransfer.getData("text/plain");
    setDraggedId(null);
    setDragOverId(null);
    if (!sourceId || sourceId === targetId || reorderInFlightRef.current) return;
    const ids = sortedAccounts.map((a) => a.id);
    const fromIdx = ids.indexOf(sourceId);
    const toIdx = ids.indexOf(targetId);
    if (fromIdx < 0 || toIdx < 0) return;
    const nextIds = [...ids];
    const [moved] = nextIds.splice(fromIdx, 1);
    nextIds.splice(toIdx, 0, moved);
    void handleReorderIds(nextIds);
  };

  const handlePoolToggle = async (account: CodexAccount) => {
    const previousEnabled = account.poolEnabled;
    const nextEnabled = !previousEnabled;
    if (nextEnabled) {
      const check = validatePoolEnable(account);
      if (!check.ok) {
        onShowAlert(check.message, "error", true);
        return;
      }
    }
    if (togglingPoolIdsRef.current.has(account.id)) return;
    togglingPoolIdsRef.current.add(account.id);
    setTogglingPoolIds((prev) => new Set(prev).add(account.id));
    const reqSeq = (poolToggleSeqRef.current[account.id] ?? 0) + 1;
    poolToggleSeqRef.current[account.id] = reqSeq;

    onPatchSnapshot((prev) => ({
      ...prev,
      codexAccounts: prev.codexAccounts.map((a) =>
        a.id === account.id ? { ...a, poolEnabled: nextEnabled } : a,
      ),
    }));

    try {
      const next = await api.setCodexPoolEnabled({
        accountId: account.id,
        enabled: nextEnabled,
      });
      if (poolToggleSeqRef.current[account.id] === reqSeq) {
        onCommitSnapshot(next);
      }
    } catch (err: unknown) {
      if (poolToggleSeqRef.current[account.id] === reqSeq) {
        onPatchSnapshot((prev) => ({
          ...prev,
          codexAccounts: prev.codexAccounts.map((a) =>
            a.id === account.id ? { ...a, poolEnabled: previousEnabled } : a,
          ),
        }));
        onShowAlert(
          mapErrorToMessage("codex_pool", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      togglingPoolIdsRef.current.delete(account.id);
      if (mountedRef.current) {
        setTogglingPoolIds((prev) => {
          const next = new Set(prev);
          next.delete(account.id);
          return next;
        });
      }
    }
  };

  const handlePrimeNow = async (account: CodexAccount) => {
    if (primeInFlightRef.current || primingAccountId !== null) return;
    primeInFlightRef.current = true;
    setPrimingAccountId(account.id);
    try {
      const res = await api.primeCodexNow({ accountId: account.id });
      onShowAlert(redactSensitiveUiText(res.message), "info");
    } catch (err: unknown) {
      setPrimingAccountId(null);
      onShowAlert(
        mapErrorToMessage("codex_prime", extractErrorPayload(err)),
        "error",
        true,
      );
    } finally {
      primeInFlightRef.current = false;
    }
  };

  const handleRefreshSingle = async (account: CodexAccount) => {
    closeMenu();
    if (refreshSingleInFlightRef.current) return;
    refreshSingleInFlightRef.current = true;
    try {
      const next = await api.refreshSingleAccount({
        toolId: "codex",
        accountId: account.id,
      });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      onShowAlert(
        mapErrorToMessage("refresh_single", extractErrorPayload(err)),
        "error",
        true,
      );
    } finally {
      refreshSingleInFlightRef.current = false;
    }
  };

  const openAccountModal = (
    kind: "weekly_lock" | "rename" | "delete",
    account: CodexAccount,
  ) => {
    const triggerEl = getMenuButton(account.id);
    closeMenu();
    setModalError(null);
    modalBusyRef.current = false;
    setModalBusy(false);
    setActiveModal({ kind, account, triggerEl });
  };

  const hasDefaultAccount = sortedAccounts.some((a) => a.isDefault);

  return (
    <div className="screen-root" data-testid="codex-screen-root">
      <div className="page-header">
        <div>
          <h1 className="page-title">Codex proxy</h1>
          <p className="page-subtitle">
            {snapshot.settings.autoRefreshCodexOauth
              ? "Fill-first queue · OAuth auto-refresh ON"
              : "Fill-first queue · OAuth auto-refresh OFF"}
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            data-testid="codex-refresh-btn"
            disabled={refreshingAll || isLoading}
            onClick={() => void handleRefreshAll()}
          >
            <RefreshCw size={13} className={refreshingAll ? "spin" : undefined} />
            <span>Refresh all</span>
          </button>
          <button
            type="button"
            className="btn btn--primary"
            data-testid="codex-add-account-btn"
            onClick={(e) => {
              setModalError(null);
              modalBusyRef.current = false;
              setModalBusy(false);
              setActiveModal({
                kind: "add",
                mode: hasDefaultAccount ? "new_profile" : "import_default",
                defaultName: hasDefaultAccount
                  ? `Codex Account ${sortedAccounts.length + 1}`
                  : "Machine Default",
                triggerEl: e.currentTarget,
              });
            }}
          >
            <Plus size={14} />
            <span>Add account</span>
          </button>
        </div>
      </div>

      <ProxyControlDeck
        proxyConfig={snapshot.proxyConfig}
        proxyStatus={snapshot.proxyStatus}
        togglingProxy={togglingProxy}
        opsUnauthorized={opsUnauthorized}
        onSetFailover={handleSetFailover}
        onToggleProxy={handleToggleProxy}
        onCopyEndpoint={handleCopyEndpoint}
        onCopyLanEndpoint={handleCopyLanEndpoint}
        onCopyKey={handleCopyKey}
        onOpsUnauthorized={onOpsUnauthorized}
        onOpenRotateKey={(triggerEl) => {
          setModalError(null);
          modalBusyRef.current = false;
          setModalBusy(false);
          setActiveModal({ kind: "rotate_key", triggerEl });
        }}
        onOpenKeysModal={(triggerEl) => {
          setModalError(null);
          modalBusyRef.current = false;
          setModalBusy(false);
          setActiveModal({ kind: "proxy_keys", triggerEl });
        }}
      />

      {isLoading && sortedAccounts.length === 0 ? (
        <div className="card skeleton-card" aria-busy="true">
          <div className="skeleton-line skeleton-line--w45" />
          <div className="skeleton-line" />
          <div className="skeleton-line skeleton-line--w92" />
        </div>
      ) : sortedAccounts.length === 0 ? (
        <div className="card empty-card">
          <h2 className="empty-title">No Codex accounts in pool yet</h2>
          <p className="empty-desc">
            Import your existing Machine Default (~/.codex) session or sign in to a separate isolated profile for automatic Fill-First failover.
          </p>
          <div className="empty-actions">
            <button
              type="button"
              className="btn"
              data-testid="codex-empty-import-btn"
              onClick={(e) => {
                setModalError(null);
                modalBusyRef.current = false;
                setModalBusy(false);
                setActiveModal({
                  kind: "add",
                  mode: "import_default",
                  defaultName: "Machine Default",
                  triggerEl: e.currentTarget,
                });
              }}
            >
              Import ~/.codex
            </button>
            <button
              type="button"
              className="btn btn--primary"
              data-testid="codex-empty-login-btn"
              onClick={(e) => {
                setModalError(null);
                modalBusyRef.current = false;
                setModalBusy(false);
                setActiveModal({
                  kind: "add",
                  mode: "new_profile",
                  defaultName: "Codex Account 1",
                  triggerEl: e.currentTarget,
                });
              }}
            >
              Sign in new OAuth profile
            </button>
          </div>
        </div>
      ) : (
        <section className="card queue-card" aria-label="Fill-First queue">
          <div className="queue-header">
            <span>Order</span>
            <span>Account</span>
            <span>Quota · 5h / 7d</span>
            <span>Pool</span>
            <span className="sr-only">Actions</span>
          </div>

          {sortedAccounts.map((acc, index) => (
            <CodexQueueRow
              key={acc.id}
              account={acc}
              index={index}
              totalCount={sortedAccounts.length}
              proxyConfig={snapshot.proxyConfig}
              proxyStatus={snapshot.proxyStatus}
              nowMs={nowMs}
              primingAccountId={primingAccountId}
              startingLogin={startingLogin}
              reordering={reordering}
              togglingPool={togglingPoolIds.has(acc.id)}
              isMenuOpen={openMenuId === acc.id}
              isDragOver={dragOverId === acc.id}
              menuContainerRef={menuContainerRef}
              registerMenuButton={registerMenuButton}
              onMoveByDelta={moveRowByDelta}
              onReorderKeyDown={handleReorderKeyDown}
              onDragStart={(e, accountId) => {
                setDraggedId(accountId);
                e.dataTransfer.setData("text/plain", accountId);
                e.dataTransfer.effectAllowed = "move";
              }}
              onDragEnd={() => {
                setDraggedId(null);
                setDragOverId(null);
              }}
              onDragOver={(e, accountId) => {
                e.preventDefault();
                if (draggedId && draggedId !== accountId) {
                  setDragOverId(accountId);
                }
              }}
              onDragLeave={(accountId) => {
                if (dragOverId === accountId) setDragOverId(null);
              }}
              onDrop={handleDropOnRow}
              onRelogin={(accountId, triggerEl) =>
                void startLoginFlow({ mode: "relogin", accountId }, triggerEl)
              }
              onPrimeNow={(account) => void handlePrimeNow(account)}
              onPoolToggle={(account) => void handlePoolToggle(account)}
              onToggleMenu={toggleMenu}
              onOpenWeeklyLock={(account) => openAccountModal("weekly_lock", account)}
              onOpenSchedule={
                onOpenSchedule
                  ? (account) => {
                      closeMenu();
                      onOpenSchedule(account);
                    }
                  : undefined
              }
              onOpenRename={(account) => openAccountModal("rename", account)}
              onRefreshSingle={(account) => void handleRefreshSingle(account)}
              onOpenDelete={(account) => openAccountModal("delete", account)}
            />
          ))}
        </section>
      )}

      {activeModal?.kind === "add" ? (
        <AddCodexModal
          initialMode={activeModal.mode}
          initialName={activeModal.defaultName}
          hasDefaultAccount={hasDefaultAccount}
          platformOs={snapshot.platformCapabilities?.os}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          opsUnauthorized={opsUnauthorized}
          onOpsUnauthorized={onOpsUnauthorized}
          onSubmit={handleAddSubmit}
          onClose={() => {
            if (!modalBusyRef.current) setActiveModal(null);
          }}
        />
      ) : null}

      {loginWatch ? (
        <CodexLoginWatchModal
          watchState={loginWatch}
          busy={loginWatchBusy}
          returnFocusElement={loginWatch.returnFocusElement}
          opsUnauthorized={opsUnauthorized}
          onOpsUnauthorized={onOpsUnauthorized}
          onCancelPending={async () => {
            if (loginWatchBusyRef.current) return;
            loginWatchBusyRef.current = true;
            setLoginWatchBusy(true);
            const pendingId = loginWatch.pendingId;
            try {
              const next = await api.cancelCodexLogin({ pendingId });
              onCommitSnapshot(next);
              setLoginWatch((prev) =>
                prev?.pendingId === pendingId ? null : prev,
              );
            } catch (err: unknown) {
              const payload = extractErrorPayload(err);
              if (payload.code === "ERR_NOT_FOUND") {
                setLoginWatch((prev) =>
                  prev?.pendingId === pendingId ? null : prev,
                );
              } else {
                onShowAlert(
                  mapErrorToMessage("codex_login", payload),
                  "error",
                  true,
                );
              }
            } finally {
              loginWatchBusyRef.current = false;
              if (mountedRef.current) {
                setLoginWatchBusy(false);
              }
            }
          }}
          onRetry={async () => {
            if (loginWatchBusyRef.current) return;
            loginWatchBusyRef.current = true;
            setLoginWatchBusy(true);
            const currentPendingId = loginWatch.pendingId;
            try {
              const req: StartCodexLoginRequest =
                loginWatch.mode === "relogin"
                  ? { mode: "relogin", accountId: loginWatch.accountId }
                  : { mode: "new_profile", name: loginWatch.name };
              const started = await api.startCodexLogin(req);
              setLoginWatch((prev) =>
                prev && prev.pendingId === currentPendingId
                  ? {
                      ...prev,
                      status: "pending",
                      pendingId: started.pendingId,
                      errorMessage: undefined,
                    }
                  : prev,
              );
            } catch (err: unknown) {
              const errMsg = mapErrorToMessage(
                "codex_login",
                extractErrorPayload(err),
              );
              setLoginWatch((prev) =>
                prev && prev.pendingId === currentPendingId
                  ? {
                      ...prev,
                      status: "error",
                      errorMessage: errMsg,
                    }
                  : prev,
              );
            } finally {
              loginWatchBusyRef.current = false;
              if (mountedRef.current) {
                setLoginWatchBusy(false);
              }
            }
          }}
          onCloseError={() => {
            if (!loginWatchBusyRef.current) {
              setLoginWatch(null);
            }
          }}
        />
      ) : null}

      {activeModal?.kind === "weekly_lock" ? (
        <WeeklyLockModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          onSave={async (enabled, remainingThreshold) => {
            if (modalBusyRef.current) return;
            modalBusyRef.current = true;
            const seq = ++modalSeqRef.current;
            const targetId = activeModal.account.id;
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.setCodexWeeklyLock({
                accountId: targetId,
                enabled,
                remainingThreshold,
              });
              if (modalSeqRef.current === seq) {
                onCommitSnapshot(next);
                if (mountedRef.current) {
                  setActiveModal(null);
                }
              }
            } catch (err: unknown) {
              if (modalSeqRef.current === seq) {
                const msg = mapErrorToMessage(
                  "codex_weekly_lock",
                  extractErrorPayload(err),
                );
                if (mountedRef.current) {
                  setModalError(msg);
                } else {
                  onShowAlert(msg, "error", true);
                }
              }
            } finally {
              if (modalSeqRef.current === seq) {
                modalBusyRef.current = false;
                if (mountedRef.current) {
                  setModalBusy(false);
                }
              }
            }
          }}
          onClose={() => {
            if (!modalBusyRef.current) setActiveModal(null);
          }}
        />
      ) : null}

      {activeModal?.kind === "rename" ? (
        <CodexRenameModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          onSave={async (name) => {
            if (modalBusyRef.current) return;
            modalBusyRef.current = true;
            const seq = ++modalSeqRef.current;
            const targetId = activeModal.account.id;
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.renameAccount({
                toolId: "codex",
                accountId: targetId,
                name,
              });
              if (modalSeqRef.current === seq) {
                onCommitSnapshot(next);
                if (mountedRef.current) {
                  setActiveModal(null);
                }
              }
            } catch (err: unknown) {
              if (modalSeqRef.current === seq) {
                const msg = mapErrorToMessage(
                  "rename_account",
                  extractErrorPayload(err),
                );
                if (mountedRef.current) {
                  setModalError(msg);
                } else {
                  onShowAlert(msg, "error", true);
                }
              }
            } finally {
              if (modalSeqRef.current === seq) {
                modalBusyRef.current = false;
                if (mountedRef.current) {
                  setModalBusy(false);
                }
              }
            }
          }}
          onClose={() => {
            if (!modalBusyRef.current) setActiveModal(null);
          }}
        />
      ) : null}

      {activeModal?.kind === "delete" ? (
        <CodexDeleteModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          onConfirm={async (deleteProfileData) => {
            if (modalBusyRef.current) return;
            modalBusyRef.current = true;
            const seq = ++modalSeqRef.current;
            const targetId = activeModal.account.id;
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.deleteAccount({
                toolId: "codex",
                accountId: targetId,
                deleteProfileData,
              });
              if (modalSeqRef.current === seq) {
                onCommitSnapshot(next);
                if (mountedRef.current) {
                  setActiveModal(null);
                }
              }
            } catch (err: unknown) {
              if (modalSeqRef.current === seq) {
                const msg = mapErrorToMessage(
                  "delete_account",
                  extractErrorPayload(err),
                );
                if (mountedRef.current) {
                  setModalError(msg);
                } else {
                  onShowAlert(msg, "error", true);
                }
              }
            } finally {
              if (modalSeqRef.current === seq) {
                modalBusyRef.current = false;
                if (mountedRef.current) {
                  setModalBusy(false);
                }
              }
            }
          }}
          onClose={() => {
            if (!modalBusyRef.current) setActiveModal(null);
          }}
        />
      ) : null}

      {activeModal?.kind === "rotate_key" ? (
        <RotateKeyModal
          platformOs={snapshot.platformCapabilities?.os}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          onConfirm={async () => {
            if (modalBusyRef.current) return;
            modalBusyRef.current = true;
            const seq = ++modalSeqRef.current;
            setModalBusy(true);
            setModalError(null);
            try {
              const res = await api.rotateProxyApiKey();
              if (modalSeqRef.current === seq) {
                onCommitSnapshot(res.snapshot);
                if (mountedRef.current) {
                  setActiveModal(null);
                }
                onShowAlert(MESSAGES.MSG23, "success");
              }
            } catch (err: unknown) {
              if (modalSeqRef.current === seq) {
                const payload = extractErrorPayload(err);
                if (payload.code === "ERR_UNAUTHORIZED") {
                  if (mountedRef.current) {
                    setActiveModal(null);
                  }
                  onOpsUnauthorized?.();
                  return;
                }
                const msg = mapErrorToMessage("proxy_key", payload, { platformOs });
                if (mountedRef.current) {
                  setModalError(msg);
                } else {
                  onShowAlert(msg, "error", true);
                }
              }
            } finally {
              if (modalSeqRef.current === seq) {
                modalBusyRef.current = false;
                if (mountedRef.current) {
                  setModalBusy(false);
                }
              }
            }
          }}
          onClose={() => {
            if (!modalBusyRef.current) setActiveModal(null);
          }}
        />
      ) : null}

      {activeModal?.kind === "proxy_keys" ? (
        <ProxyKeysModal
          proxyConfig={snapshot.proxyConfig}
          platformOs={platformOs}
          returnFocusElement={activeModal.triggerEl}
          onCommitSnapshot={onCommitSnapshot}
          onShowAlert={onShowAlert}
          onOpsUnauthorized={onOpsUnauthorized}
          onOpenRotatePrimary={() => {
            setModalError(null);
            modalBusyRef.current = false;
            setModalBusy(false);
            setActiveModal({
              kind: "rotate_key",
              triggerEl: activeModal.triggerEl,
            });
          }}
          onClose={() => setActiveModal(null)}
        />
      ) : null}
    </div>
  );
}
