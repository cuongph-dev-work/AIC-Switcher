import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
  type KeyboardEvent,
} from "react";
import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  Copy,
  Eye,
  EyeOff,
  GripVertical,
  MoreHorizontal,
  Plus,
  RefreshCw,
  RotateCw,
  Zap,
} from "lucide-react";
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
import { QuotaBar } from "../components/QuotaBar";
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
  shouldShowProxyStartButton,
} from "../utils/messages";
import {
  canPrimeNow,
  codexFiveHourTone,
  codexWeeklyTone,
  getCodexRowStatus,
} from "../utils/quota";
import { validateFailoverPct, validatePoolEnable } from "../utils/validation";
import type { AlertBannerKind } from "../components/AppShell";

interface CodexScreenProps {
  snapshot: AppSnapshot;
  isLoading: boolean;
  primingAccountId: string | null;
  setPrimingAccountId: (id: string | null) => void;
  loginWatch: CodexLoginWatchState | null;
  setLoginWatch: (state: CodexLoginWatchState | null) => void;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onShowAlert: (message: string, kind: AlertBannerKind, persistent?: boolean) => void;
}

type ActiveModal =
  | { kind: "add"; mode: CodexAddMode; defaultName: string }
  | { kind: "weekly_lock"; account: CodexAccount }
  | { kind: "rename"; account: CodexAccount }
  | { kind: "delete"; account: CodexAccount }
  | { kind: "rotate_key" }
  | null;

const FAILOVER_OPTIONS: readonly FailoverThreshold[] = [10, 5, 0];

export function CodexScreen({
  snapshot,
  isLoading,
  primingAccountId,
  setPrimingAccountId,
  loginWatch,
  setLoginWatch,
  onCommitSnapshot,
  onShowAlert,
}: CodexScreenProps) {
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [togglingProxy, setTogglingProxy] = useState(false);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const revealTimerRef = useRef<number | null>(null);

  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [loginWatchBusy, setLoginWatchBusy] = useState(false);

  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const menuBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const menuContainerRef = useRef<HTMLDivElement | null>(null);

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

  useEffect(() => {
    if (!hasCoolingAccount) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [hasCoolingAccount]);

  useEffect(() => {
    return () => {
      if (revealTimerRef.current !== null) {
        window.clearTimeout(revealTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!openMenuId) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (
        menuContainerRef.current &&
        !menuContainerRef.current.contains(e.target as Node)
      ) {
        setOpenMenuId(null);
      }
    };
    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        const btn = menuBtnRefs.current[openMenuId];
        setOpenMenuId(null);
        btn?.focus();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [openMenuId]);

  const clearRevealedKey = () => {
    if (revealTimerRef.current !== null) {
      window.clearTimeout(revealTimerRef.current);
      revealTimerRef.current = null;
    }
    setRevealedSecret(null);
  };

  const handleRefreshAll = async () => {
    setRefreshingAll(true);
    try {
      const next = await api.refreshAllQuotas({ toolId: "codex", force: true });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      onShowAlert(mapErrorToMessage("refresh_all", payload), "error", true);
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleToggleProxy = async () => {
    setTogglingProxy(true);
    const shouldStart = shouldShowProxyStartButton(snapshot.proxyStatus);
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
      setTogglingProxy(false);
    }
  };

  const handleSetFailover = async (pct: FailoverThreshold) => {
    const chk = validateFailoverPct(pct);
    if (!chk.ok) {
      onShowAlert(chk.message, "error", true);
      return;
    }
    const previous = snapshot;
    onCommitSnapshot({
      ...snapshot,
      proxyConfig: { ...snapshot.proxyConfig, failoverRemainingPct: chk.value },
    });
    try {
      const next = await api.setProxyFailoverThreshold({
        failoverRemainingPct: chk.value,
      });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      onCommitSnapshot(previous);
      onShowAlert(
        mapErrorToMessage("proxy_failover", extractErrorPayload(err)),
        "error",
        true,
      );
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

  const handleRevealKey = async () => {
    if (revealedSecret !== null) {
      clearRevealedKey();
      return;
    }
    try {
      const res = await api.revealProxyApiKey();
      clearRevealedKey();
      setRevealedSecret(res.secret);
      revealTimerRef.current = window.setTimeout(() => {
        setRevealedSecret(null);
        revealTimerRef.current = null;
      }, 15_000);
    } catch (err: unknown) {
      onShowAlert(
        mapErrorToMessage("proxy_key", extractErrorPayload(err)),
        "error",
        true,
      );
    }
  };

  const handleCopyKey = async () => {
    try {
      const res = await api.revealProxyApiKey();
      await copyTextToClipboard(res.secret);
      onShowAlert(MESSAGES.MSG06, "success");
    } catch (err: unknown) {
      onShowAlert(
        mapErrorToMessage("proxy_key", extractErrorPayload(err)),
        "error",
        true,
      );
    }
  };

  const startLoginFlow = async (req: StartCodexLoginRequest): Promise<boolean> => {
    try {
      const started = await api.startCodexLogin(req);
      setActiveModal(null);
      setModalError(null);
      setLoginWatch({
        status: "pending",
        pendingId: started.pendingId,
        mode: req.mode,
        name: req.name,
        accountId: req.accountId,
      });
      return true;
    } catch (err: unknown) {
      const msg = mapErrorToMessage("codex_login", extractErrorPayload(err));
      if (activeModal?.kind === "add") {
        setModalError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
      return false;
    }
  };

  const handleAddSubmit = async (mode: CodexAddMode, name: string) => {
    setModalBusy(true);
    setModalError(null);
    try {
      if (mode === "import_default") {
        const next = await api.importDefaultCodexAccount({ name });
        onCommitSnapshot(next);
        setActiveModal(null);
      } else {
        await startLoginFlow({ mode: "new_profile", name });
      }
    } catch (err: unknown) {
      setModalError(mapErrorToMessage("import_default", extractErrorPayload(err)));
    } finally {
      setModalBusy(false);
    }
  };

  const handleReorderIds = async (orderedAccountIds: string[]) => {
    const previous = snapshot;
    const optimisticAccounts = orderedAccountIds
      .map((id, idx) => {
        const acc = snapshot.codexAccounts.find((a) => a.id === id);
        return acc ? { ...acc, order: idx + 1 } : null;
      })
      .filter((acc): acc is CodexAccount => acc !== null);

    onCommitSnapshot({
      ...snapshot,
      codexAccounts: optimisticAccounts,
    });

    try {
      const next = await api.reorderCodexQueue({ orderedAccountIds });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      onCommitSnapshot(previous);
      onShowAlert(
        mapErrorToMessage("codex_reorder", extractErrorPayload(err)),
        "error",
        true,
      );
    }
  };

  const moveRowByDelta = (accountId: string, delta: -1 | 1) => {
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
    if (!sourceId || sourceId === targetId) return;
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
    const nextEnabled = !account.poolEnabled;
    if (nextEnabled) {
      const check = validatePoolEnable(account);
      if (!check.ok) {
        onShowAlert(check.message, "error", true);
        return;
      }
    }
    const previous = snapshot;
    onCommitSnapshot({
      ...snapshot,
      codexAccounts: snapshot.codexAccounts.map((a) =>
        a.id === account.id ? { ...a, poolEnabled: nextEnabled } : a,
      ),
    });
    try {
      const next = await api.setCodexPoolEnabled({
        accountId: account.id,
        enabled: nextEnabled,
      });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      onCommitSnapshot(previous);
      onShowAlert(
        mapErrorToMessage("codex_pool", extractErrorPayload(err)),
        "error",
        true,
      );
    }
  };

  const handlePrimeNow = async (account: CodexAccount) => {
    setPrimingAccountId(account.id);
    try {
      const res = await api.primeCodexNow({ accountId: account.id });
      onShowAlert(res.message, "info");
    } catch (err: unknown) {
      setPrimingAccountId(null);
      onShowAlert(
        mapErrorToMessage("codex_prime", extractErrorPayload(err)),
        "error",
        true,
      );
    }
  };

  const handleRefreshSingle = async (account: CodexAccount) => {
    setOpenMenuId(null);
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
    }
  };

  const hasDefaultAccount = sortedAccounts.some((a) => a.isDefault);
  const proxyStartMode = shouldShowProxyStartButton(snapshot.proxyStatus);
  const proxyStateTitle =
    snapshot.proxyStatus.state === "running"
      ? "Proxy running"
      : snapshot.proxyStatus.state === "errored"
        ? "Proxy errored"
        : "Proxy stopped";

  const maskedKey = `${snapshot.proxyConfig.keyPrefix}••••${snapshot.proxyConfig.keyLast4}`;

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
            onClick={() => {
              setModalError(null);
              setActiveModal({
                kind: "add",
                mode: hasDefaultAccount ? "new_profile" : "import_default",
                defaultName: hasDefaultAccount
                  ? `Codex Account ${sortedAccounts.length + 1}`
                  : "Machine Default",
              });
            }}
          >
            <Plus size={14} />
            <span>Add account</span>
          </button>
        </div>
      </div>

      <section className="card proxy-deck" aria-label="Codex Local Proxy control">
        <div className="proxy-deck-top">
          <div className="proxy-deck-status">
            <span className={`status-dot status-dot--${snapshot.proxyStatus.state}`} />
            <div>
              <div className="proxy-deck-title">{proxyStateTitle}</div>
              <div className="proxy-deck-serving">
                {snapshot.proxyStatus.state === "running"
                  ? snapshot.proxyStatus.servingAccountName
                    ? `Serving ${snapshot.proxyStatus.servingAccountName}`
                    : "No eligible slot"
                  : snapshot.proxyStatus.state === "errored"
                    ? "Start failed or credential unavailable"
                    : "Start proxy to serve Synara Codex"}
              </div>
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
                      snapshot.proxyConfig.failoverRemainingPct === pct
                        ? "segmented-btn--active"
                        : ""
                    }`}
                    data-testid={`codex-failover-${pct}-btn`}
                    aria-pressed={snapshot.proxyConfig.failoverRemainingPct === pct}
                    onClick={() => void handleSetFailover(pct)}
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
              onClick={() => void handleToggleProxy()}
            >
              {proxyStartMode ? "Start" : "Stop"}
            </button>
          </div>
        </div>

        {snapshot.proxyStatus.state === "errored" && snapshot.proxyStatus.error ? (
          <div className="inline-alert" role="alert">
            <AlertCircle size={14} />
            <span>{snapshot.proxyStatus.error}</span>
          </div>
        ) : null}

        <div className="patchbay-strip">
          <div className="patchbay-group">
            <span className="patchbay-label">Endpoint</span>
            <span className="patchbay-value mono tabular">
              http://127.0.0.1:{snapshot.proxyConfig.port}/v1
            </span>
            <button
              type="button"
              className="icon-btn"
              data-testid="codex-copy-endpoint-btn"
              aria-label="Copy proxy endpoint"
              onClick={() => void handleCopyEndpoint()}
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
              onClick={() => void handleRevealKey()}
            >
              {revealedSecret ? <EyeOff size={13} /> : <Eye size={13} />}
            </button>
            <button
              type="button"
              className="icon-btn"
              data-testid="codex-copy-key-btn"
              aria-label="Copy API key"
              onClick={() => void handleCopyKey()}
            >
              <Copy size={13} />
            </button>
            <button
              type="button"
              className="icon-btn"
              data-testid="codex-rotate-key-btn"
              aria-label="Rotate API key"
              onClick={() => {
                setModalError(null);
                setActiveModal({ kind: "rotate_key" });
              }}
            >
              <RotateCw size={13} />
            </button>
            <span className="patchbay-tag">For Synara Codex</span>
          </div>
        </div>
      </section>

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
              onClick={() => {
                setModalError(null);
                setActiveModal({
                  kind: "add",
                  mode: "import_default",
                  defaultName: "Machine Default",
                });
              }}
            >
              Import ~/.codex
            </button>
            <button
              type="button"
              className="btn btn--primary"
              data-testid="codex-empty-login-btn"
              onClick={() => {
                setModalError(null);
                setActiveModal({
                  kind: "add",
                  mode: "new_profile",
                  defaultName: "Codex Account 1",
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
            <span>5-hour left</span>
            <span>Weekly left</span>
            <span>Pool</span>
            <span className="sr-only">Actions</span>
          </div>

          {sortedAccounts.map((acc, index) => {
            const rowStatus = getCodexRowStatus(
              acc,
              snapshot.proxyConfig,
              snapshot.proxyStatus,
              nowMs,
            );
            const hasError = Boolean(acc.quota?.error);
            const weeklyLocked = Boolean(acc.weeklyLock?.enabled && acc.weeklyLock.locked);
            const fiveHourPres = codexFiveHourTone(
              acc.quota?.fiveHour.remainingPct,
              snapshot.proxyConfig.failoverRemainingPct,
              weeklyLocked,
              hasError,
            );
            const weeklyPres = codexWeeklyTone(
              acc.quota?.weekly.remainingPct,
              acc.weeklyLock,
              hasError,
            );
            const showPrime = canPrimeNow(acc, snapshot.proxyStatus);
            const isPriming = primingAccountId === acc.id;
            const isLast = index === sortedAccounts.length - 1;
            const isServing = rowStatus.kind === "serving";
            const isMenuOpen = openMenuId === acc.id;

            return (
              <div
                key={acc.id}
                className={[
                  "queue-row",
                  isServing ? "queue-row--serving" : "",
                  isLast ? "queue-row--last" : "",
                  dragOverId === acc.id ? "queue-row--drag-over" : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
                onDragOver={(e) => {
                  e.preventDefault();
                  if (draggedId && draggedId !== acc.id) {
                    setDragOverId(acc.id);
                  }
                }}
                onDragLeave={() => {
                  if (dragOverId === acc.id) setDragOverId(null);
                }}
                onDrop={(e) => handleDropOnRow(e, acc.id)}
              >
                <div className="order-cell">
                  <div
                    role="button"
                    tabIndex={0}
                    draggable
                    data-testid={`codex-row-${acc.id}-reorder`}
                    className="reorder-handle mono tabular"
                    aria-label={`Reorder ${acc.name} (position ${acc.order}). Press Alt+Up or Alt+Down.`}
                    onKeyDown={(e) => handleReorderKeyDown(e, acc.id)}
                    onDragStart={(e) => {
                      setDraggedId(acc.id);
                      e.dataTransfer.setData("text/plain", acc.id);
                      e.dataTransfer.effectAllowed = "move";
                    }}
                    onDragEnd={() => {
                      setDraggedId(null);
                      setDragOverId(null);
                    }}
                  >
                    <GripVertical size={11} />
                    <span>{acc.order}</span>
                  </div>
                  <div className="reorder-arrows">
                    <button
                      type="button"
                      className="micro-arrow-btn"
                      aria-label={`Move ${acc.name} up`}
                      disabled={index === 0}
                      onClick={() => moveRowByDelta(acc.id, -1)}
                    >
                      <ArrowUp size={10} />
                    </button>
                    <button
                      type="button"
                      className="micro-arrow-btn"
                      aria-label={`Move ${acc.name} down`}
                      disabled={index === sortedAccounts.length - 1}
                      onClick={() => moveRowByDelta(acc.id, 1)}
                    >
                      <ArrowDown size={10} />
                    </button>
                  </div>
                </div>

                <div className="account-cell">
                  <div className="account-name-row">
                    <span className="account-name" title={acc.name}>
                      {acc.name}
                    </span>
                    {acc.plan ? <span className="plan-pill">{acc.plan}</span> : null}
                    {acc.isDefault ? <span className="plan-pill">Default</span> : null}
                  </div>
                  <div className="row-status-line">
                    <span className={`status-text--${rowStatus.tone}`}>
                      {rowStatus.label}
                    </span>
                    {rowStatus.resetCreditsCount ? (
                      <span className="credits-badge">
                        {rowStatus.resetCreditsCount} resets left
                      </span>
                    ) : null}
                    {rowStatus.kind === "needs-login" ? (
                      <button
                        type="button"
                        className="btn btn--sm"
                        data-testid={`codex-row-${acc.id}-relogin-btn`}
                        onClick={() =>
                          void startLoginFlow({ mode: "relogin", accountId: acc.id })
                        }
                      >
                        Re-login
                      </button>
                    ) : null}
                    {showPrime ? (
                      <button
                        type="button"
                        className="btn btn--sm"
                        data-testid={`codex-row-${acc.id}-prime-btn`}
                        disabled={primingAccountId !== null}
                        onClick={() => void handlePrimeNow(acc)}
                      >
                        <Zap size={11} />
                        <span>{isPriming ? "Priming..." : "Prime now"}</span>
                      </button>
                    ) : null}
                  </div>
                </div>

                <QuotaBar
                  presentation={fiveHourPres}
                  window={acc.quota?.fiveHour}
                  quotaError={acc.quota?.error}
                  markerPct={snapshot.proxyConfig.failoverRemainingPct}
                />

                <QuotaBar
                  presentation={weeklyPres}
                  window={acc.quota?.weekly}
                  quotaError={acc.quota?.error}
                />

                <div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={acc.poolEnabled}
                    aria-label={`Include ${acc.name} in pool`}
                    data-testid={`codex-row-${acc.id}-pool-toggle`}
                    className={`switch ${acc.poolEnabled ? "switch--on" : ""}`}
                    disabled={rowStatus.poolDisabled}
                    onClick={() => void handlePoolToggle(acc)}
                  >
                    <span className="switch-thumb" />
                  </button>
                </div>

                <div
                  className="row-menu-wrap"
                  ref={isMenuOpen ? menuContainerRef : undefined}
                >
                  <button
                    type="button"
                    ref={(el) => {
                      menuBtnRefs.current[acc.id] = el;
                    }}
                    className="icon-btn icon-btn--ghost"
                    data-testid={`codex-row-${acc.id}-menu-btn`}
                    aria-label={`More actions for ${acc.name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                    onClick={() =>
                      setOpenMenuId((prev) => (prev === acc.id ? null : acc.id))
                    }
                  >
                    <MoreHorizontal size={15} />
                  </button>

                  {isMenuOpen ? (
                    <div className="dropdown-menu" role="menu">
                      <button
                        type="button"
                        role="menuitem"
                        className="dropdown-item"
                        data-testid="codex-row-menu-lock"
                        onClick={() => {
                          setOpenMenuId(null);
                          setModalError(null);
                          setActiveModal({ kind: "weekly_lock", account: acc });
                        }}
                      >
                        Weekly lock
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="dropdown-item"
                        data-testid="codex-row-menu-rename"
                        onClick={() => {
                          setOpenMenuId(null);
                          setModalError(null);
                          setActiveModal({ kind: "rename", account: acc });
                        }}
                      >
                        Rename
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="dropdown-item"
                        data-testid="codex-row-menu-refresh"
                        onClick={() => void handleRefreshSingle(acc)}
                      >
                        Refresh quota
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="dropdown-item dropdown-item--danger"
                        data-testid="codex-row-menu-delete"
                        onClick={() => {
                          setOpenMenuId(null);
                          setModalError(null);
                          setActiveModal({ kind: "delete", account: acc });
                        }}
                      >
                        Delete
                      </button>
                    </div>
                  ) : null}
                </div>
              </div>
            );
          })}
        </section>
      )}

      {activeModal?.kind === "add" ? (
        <AddCodexModal
          initialMode={activeModal.mode}
          initialName={activeModal.defaultName}
          hasDefaultAccount={hasDefaultAccount}
          submitting={modalBusy}
          serverError={modalError}
          onSubmit={handleAddSubmit}
          onClose={() => setActiveModal(null)}
        />
      ) : null}

      {loginWatch ? (
        <CodexLoginWatchModal
          watchState={loginWatch}
          busy={loginWatchBusy}
          onCancelPending={async () => {
            setLoginWatchBusy(true);
            try {
              const next = await api.cancelCodexLogin({
                pendingId: loginWatch.pendingId,
              });
              onCommitSnapshot(next);
              setLoginWatch(null);
            } catch (err: unknown) {
              const payload = extractErrorPayload(err);
              if (payload.code === "ERR_NOT_FOUND") {
                setLoginWatch(null);
              } else {
                onShowAlert(
                  mapErrorToMessage("codex_login", payload),
                  "error",
                  true,
                );
              }
            } finally {
              setLoginWatchBusy(false);
            }
          }}
          onRetry={async () => {
            setLoginWatchBusy(true);
            try {
              const req: StartCodexLoginRequest =
                loginWatch.mode === "relogin"
                  ? { mode: "relogin", accountId: loginWatch.accountId }
                  : { mode: "new_profile", name: loginWatch.name };
              const started = await api.startCodexLogin(req);
              setLoginWatch({
                ...loginWatch,
                status: "pending",
                pendingId: started.pendingId,
                errorMessage: undefined,
              });
            } catch (err: unknown) {
              setLoginWatch({
                ...loginWatch,
                status: "error",
                errorMessage: mapErrorToMessage(
                  "codex_login",
                  extractErrorPayload(err),
                ),
              });
            } finally {
              setLoginWatchBusy(false);
            }
          }}
          onCloseError={() => setLoginWatch(null)}
        />
      ) : null}

      {activeModal?.kind === "weekly_lock" ? (
        <WeeklyLockModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={menuBtnRefs.current[activeModal.account.id]}
          onSave={async (enabled, remainingThreshold) => {
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.setCodexWeeklyLock({
                accountId: activeModal.account.id,
                enabled,
                remainingThreshold,
              });
              onCommitSnapshot(next);
              setActiveModal(null);
            } catch (err: unknown) {
              setModalError(
                mapErrorToMessage("codex_weekly_lock", extractErrorPayload(err)),
              );
            } finally {
              setModalBusy(false);
            }
          }}
          onClose={() => setActiveModal(null)}
        />
      ) : null}

      {activeModal?.kind === "rename" ? (
        <CodexRenameModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={menuBtnRefs.current[activeModal.account.id]}
          onSave={async (name) => {
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.renameAccount({
                toolId: "codex",
                accountId: activeModal.account.id,
                name,
              });
              onCommitSnapshot(next);
              setActiveModal(null);
            } catch (err: unknown) {
              setModalError(
                mapErrorToMessage("rename_account", extractErrorPayload(err)),
              );
            } finally {
              setModalBusy(false);
            }
          }}
          onClose={() => setActiveModal(null)}
        />
      ) : null}

      {activeModal?.kind === "delete" ? (
        <CodexDeleteModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={menuBtnRefs.current[activeModal.account.id]}
          onConfirm={async (deleteProfileData) => {
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.deleteAccount({
                toolId: "codex",
                accountId: activeModal.account.id,
                deleteProfileData,
              });
              onCommitSnapshot(next);
              setActiveModal(null);
            } catch (err: unknown) {
              setModalError(
                mapErrorToMessage("delete_account", extractErrorPayload(err)),
              );
            } finally {
              setModalBusy(false);
            }
          }}
          onClose={() => setActiveModal(null)}
        />
      ) : null}

      {activeModal?.kind === "rotate_key" ? (
        <RotateKeyModal
          submitting={modalBusy}
          serverError={modalError}
          onConfirm={async () => {
            setModalBusy(true);
            setModalError(null);
            try {
              const res = await api.rotateProxyApiKey();
              clearRevealedKey();
              onCommitSnapshot(res.snapshot);
              setActiveModal(null);
              onShowAlert(MESSAGES.MSG23, "success");
            } catch (err: unknown) {
              setModalError(
                mapErrorToMessage("proxy_key", extractErrorPayload(err)),
              );
            } finally {
              setModalBusy(false);
            }
          }}
          onClose={() => setActiveModal(null)}
        />
      ) : null}
    </div>
  );
}
