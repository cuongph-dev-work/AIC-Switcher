import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import {
  AlertCircle,
  ArrowLeftRight,
  LogOut,
  MoreHorizontal,
  Plus,
  RefreshCw,
} from "lucide-react";
import {
  AgyDeleteModal,
  AgyLoginWatchModal,
  AgyRenameModal,
  type AgyLoginWatchState,
} from "../components/AgyModals";
import type { AlertBannerKind } from "../components/AppShell";
import { QuotaBar } from "../components/QuotaBar";
import { api, extractErrorPayload } from "../tauri";
import type {
  AntigravityAccount,
  AntigravityBucketGroup,
  AppSnapshot,
} from "../types";
import { mapErrorToMessage, redactSensitiveUiText } from "../utils/messages";
import {
  agyFiveHourTone,
  agyWeeklyTone,
  formatRelativeTime,
  formatRemainingPct,
  getAgyBucket,
  getAgyRowStatus,
  sortAntigravityAccounts,
} from "../utils/quota";
import { useRowActionMenu } from "../utils/useRowActionMenu";

interface AntigravityScreenProps {
  snapshot: AppSnapshot;
  isLoading: boolean;
  focusedAccountId: string | null;
  onClearFocusAccount: () => void;
  loginWatch: AgyLoginWatchState | null;
  setLoginWatch: Dispatch<SetStateAction<AgyLoginWatchState | null>>;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onShowAlert: (message: string, kind: AlertBannerKind, persistent?: boolean) => void;
}

type ActiveModal =
  | { kind: "rename"; account: AntigravityAccount; triggerEl: HTMLElement | null }
  | { kind: "delete"; account: AntigravityAccount; triggerEl: HTMLElement | null }
  | null;

interface BucketBoxProps {
  testId: string;
  defaultTitle: string;
  bucket: AntigravityBucketGroup | null;
  quotaError: string | null | undefined;
}

function BucketBox({ testId, defaultTitle, bucket, quotaError }: BucketBoxProps) {
  const hasError = Boolean(quotaError);
  const fivePres = agyFiveHourTone(bucket?.fiveHour.remainingPct, hasError);
  const weekPres = agyWeeklyTone(bucket?.weekly.remainingPct, hasError);

  return (
    <div className="agy-bucket-box" data-testid={testId}>
      <div className="agy-bucket-head">
        <div className="agy-bucket-title">{bucket?.title || defaultTitle}</div>
        <div className="agy-bucket-sub" title={bucket?.subtitle || undefined}>
          {bucket?.subtitle || "Model quota unavailable"}
        </div>
      </div>

      <div className="agy-meter-row">
        <div className="agy-meter-label-row">
          <span>5-hour left</span>
        </div>
        <QuotaBar
          presentation={fivePres}
          window={bucket?.fiveHour}
          quotaError={quotaError}
        />
      </div>

      <div className="agy-meter-row">
        <div className="agy-meter-label-row">
          <span>Weekly left</span>
        </div>
        <QuotaBar
          presentation={weekPres}
          window={bucket?.weekly}
          quotaError={quotaError}
        />
      </div>
    </div>
  );
}

export function AntigravityScreen({
  snapshot,
  isLoading,
  focusedAccountId,
  onClearFocusAccount,
  loginWatch,
  setLoginWatch,
  onCommitSnapshot,
  onShowAlert,
}: AntigravityScreenProps) {
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [swappingId, setSwappingId] = useState<string | null>(null);
  const [startingLogin, setStartingLogin] = useState(false);
  const [handoffBanner, setHandoffBanner] = useState<string | null>(null);

  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [loginWatchBusy, setLoginWatchBusy] = useState(false);

  const mountedRef = useRef(true);
  const refreshAllInFlightRef = useRef(false);
  const refreshSingleInFlightRef = useRef(false);
  const swappingInFlightRef = useRef(false);
  const startingLoginInFlightRef = useRef(false);
  const modalBusyRef = useRef(false);
  const modalSeqRef = useRef(0);
  const loginWatchBusyRef = useRef(false);

  const {
    openMenuId,
    menuContainerRef,
    closeMenu,
    toggleMenu,
    registerMenuButton,
    getMenuButton,
  } = useRowActionMenu();

  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const sortedAccounts = useMemo(
    () => sortAntigravityAccounts(snapshot.antigravityAccounts),
    [snapshot.antigravityAccounts],
  );

  const activeAccount = useMemo(() => {
    if (!snapshot.activeAntigravityAccountId) return null;
    return (
      snapshot.antigravityAccounts.find(
        (a) => a.id === snapshot.activeAntigravityAccountId,
      ) ?? null
    );
  }, [snapshot.activeAntigravityAccountId, snapshot.antigravityAccounts]);

  useEffect(() => {
    if (!focusedAccountId) return;
    const targetEl = rowRefs.current[focusedAccountId];
    if (targetEl) {
      targetEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
    const timer = window.setTimeout(() => {
      onClearFocusAccount();
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [focusedAccountId, onClearFocusAccount]);

  const handleRefreshAll = async () => {
    if (refreshAllInFlightRef.current) return;
    refreshAllInFlightRef.current = true;
    setRefreshingAll(true);
    try {
      const next = await api.refreshAllQuotas({
        toolId: "antigravity",
        force: true,
      });
      if (mountedRef.current) {
        onCommitSnapshot(next);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        onShowAlert(
          mapErrorToMessage("refresh_all", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      refreshAllInFlightRef.current = false;
      if (mountedRef.current) {
        setRefreshingAll(false);
      }
    }
  };

  const handleRefreshSingle = async (account: AntigravityAccount) => {
    closeMenu();
    if (refreshSingleInFlightRef.current) return;
    refreshSingleInFlightRef.current = true;
    try {
      const next = await api.refreshSingleAccount({
        toolId: "antigravity",
        accountId: account.id,
      });
      if (mountedRef.current) {
        onCommitSnapshot(next);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        onShowAlert(
          mapErrorToMessage("refresh_single", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      refreshSingleInFlightRef.current = false;
    }
  };

  const handleSwap = async (accountId: string) => {
    if (swappingInFlightRef.current) return;
    swappingInFlightRef.current = true;
    setSwappingId(accountId);
    try {
      const res = await api.swapAntigravityAccount({ accountId });
      if (mountedRef.current) {
        const safeReminder = redactSensitiveUiText(res.handoffReminder);
        onCommitSnapshot(res.snapshot);
        setHandoffBanner(safeReminder);
        onShowAlert(safeReminder, "success");
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        onShowAlert(
          mapErrorToMessage("agy_swap", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      swappingInFlightRef.current = false;
      if (mountedRef.current) {
        setSwappingId(null);
      }
    }
  };

  const handleStartLogin = async (
    mode: "add_new" | "reauth",
    accountId?: string,
    triggerEl?: HTMLElement | null,
  ) => {
    const returnFocusElement = triggerEl ?? null;
    closeMenu();
    if (startingLoginInFlightRef.current || loginWatch !== null) return;
    startingLoginInFlightRef.current = true;
    setStartingLogin(true);
    try {
      const started = await api.startAntigravityLogin({ mode, accountId });
      if (mountedRef.current) {
        setLoginWatch({
          status: "pending",
          pendingId: started.pendingId,
          previousAccountId: started.previousAccountId,
          returnFocusElement,
        });
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        onShowAlert(
          mapErrorToMessage("agy_login", extractErrorPayload(err)),
          "error",
          true,
        );
      }
    } finally {
      startingLoginInFlightRef.current = false;
      if (mountedRef.current) {
        setStartingLogin(false);
      }
    }
  };

  const openAccountModal = (
    kind: "rename" | "delete",
    account: AntigravityAccount,
  ) => {
    const triggerEl = getMenuButton(account.id);
    closeMenu();
    setModalError(null);
    modalBusyRef.current = false;
    setModalBusy(false);
    setActiveModal({ kind, account, triggerEl });
  };

  const loginLaunchDisabled = startingLogin || loginWatch !== null;
  const geminiBucket = activeAccount
    ? getAgyBucket(activeAccount, "gemini")
    : null;
  const claudeBucket = activeAccount
    ? getAgyBucket(activeAccount, "claude_gpt")
    : null;

  return (
    <div className="screen-root" data-testid="agy-screen-root">
      <div className="page-header">
        <div>
          <h1 className="page-title">Antigravity</h1>
          <p className="page-subtitle">
            Saved sessions in Windows Credential Manager
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            data-testid="agy-refresh-btn"
            disabled={refreshingAll || isLoading}
            onClick={() => void handleRefreshAll()}
          >
            <RefreshCw size={13} className={refreshingAll ? "spin" : undefined} />
            <span>Refresh all</span>
          </button>
          <button
            type="button"
            className="btn btn--primary"
            data-testid="agy-add-account-btn"
            disabled={loginLaunchDisabled}
            onClick={(e) => void handleStartLogin("add_new", undefined, e.currentTarget)}
          >
            <Plus size={14} />
            <span>Add account</span>
          </button>
        </div>
      </div>

      {activeAccount ? (
        <section className="card agy-active-card" aria-label="Active Antigravity session">
          <div className="agy-active-top">
            <div className="agy-identity">
              <div className="avatar-circle">{activeAccount.initials || "AG"}</div>
              <div className="agy-identity-meta">
                <div className="agy-title-row">
                  <span className="agy-name">
                    {activeAccount.name || activeAccount.email}
                  </span>
                  <span className="active-pill">✓ Active in agy CLI</span>
                  {activeAccount.plan ? (
                    <span className="plan-pill">{activeAccount.plan}</span>
                  ) : null}
                </div>
                {activeAccount.name && activeAccount.name !== activeAccount.email ? (
                  <div className="agy-sub-email">{activeAccount.email}</div>
                ) : null}
              </div>
            </div>

            <button
              type="button"
              className="btn"
              data-testid="agy-signout-add-btn"
              disabled={loginLaunchDisabled}
              onClick={(e) =>
                void handleStartLogin("add_new", undefined, e.currentTarget)
              }
            >
              <LogOut size={13} />
              <span>Sign out &amp; add</span>
            </button>
          </div>

          <div className="agy-buckets-grid">
            <BucketBox
              testId="agy-active-gemini-box"
              defaultTitle="Gemini models"
              bucket={geminiBucket}
              quotaError={activeAccount.quota?.error}
            />
            <BucketBox
              testId="agy-active-claude-box"
              defaultTitle="Claude & GPT"
              bucket={claudeBucket}
              quotaError={activeAccount.quota?.error}
            />
          </div>

          <div className="handoff-strip">
            {handoffBanner ||
              "Run Synara Handoff after swapping sessions so your next turn picks up the new agy CLI login."}
          </div>
        </section>
      ) : (
        <section className="card empty-card" aria-label="No active Antigravity session">
          <h2 className="empty-title">No active session in agy CLI</h2>
          <p className="empty-desc">
            Sign in to agy CLI to inspect model quotas and back up your Google session in DPAPI + Windows Credential Manager.
          </p>
          <div className="empty-actions">
            <button
              type="button"
              className="btn btn--primary"
              data-testid="agy-empty-login-btn"
              disabled={loginLaunchDisabled}
              onClick={(e) =>
                void handleStartLogin("add_new", undefined, e.currentTarget)
              }
            >
              Sign in to agy CLI
            </button>
          </div>
        </section>
      )}

      <div className="section-header-row">
        <span className="section-title">
          Saved accounts {sortedAccounts.length}
        </span>
      </div>

      {sortedAccounts.length === 0 ? (
        <div className="card empty-card">
          <p className="empty-desc">No saved Antigravity sessions yet</p>
        </div>
      ) : (
        <section className="card saved-list-card" aria-label="Saved Antigravity accounts">
          {sortedAccounts.map((acc, idx) => {
            const rowStatus = getAgyRowStatus(
              acc,
              snapshot.activeAntigravityAccountId,
            );
            const isActive = rowStatus === "active";
            const isNeedsReauth = rowStatus === "needs-login";
            const isActiveSlot = acc.id === snapshot.activeAntigravityAccountId;
            const isFocused = acc.id === focusedAccountId;
            const isLast = idx === sortedAccounts.length - 1;
            const isMenuOpen = openMenuId === acc.id;

            const hasError = Boolean(acc.quota?.error);
            const gPct = getAgyBucket(acc, "gemini")?.fiveHour.remainingPct ?? null;
            const cPct = getAgyBucket(acc, "claude_gpt")?.fiveHour.remainingPct ?? null;
            const gText = formatRemainingPct(gPct, hasError);
            const cText = formatRemainingPct(cPct, hasError);
            const lowBucketWarn =
              (gPct != null && gPct <= 20.0) || (cPct != null && cPct <= 20.0);

            return (
              <div
                key={acc.id}
                ref={(el) => {
                  rowRefs.current[acc.id] = el;
                }}
                className={[
                  "agy-row",
                  isLast ? "agy-row--last" : "",
                  isFocused ? "agy-row--focused" : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
              >
                <div className="agy-row-left">
                  <div
                    className={`avatar-circle ${isActive ? "" : "avatar-circle--muted"}`}
                  >
                    {acc.initials || "AG"}
                  </div>
                  <div className="agy-identity-meta">
                    <div className="agy-title-row">
                      <span className="account-name">
                        {acc.name || acc.email}
                      </span>
                      {acc.name && acc.name !== acc.email ? (
                        <span className="agy-sub-email">{acc.email}</span>
                      ) : null}
                    </div>
                    <div
                      className={`agy-row-summary mono tabular ${
                        lowBucketWarn ? "agy-row-summary--warn" : ""
                      }`}
                    >
                      Gemini {gText} left · Claude &amp; GPT {cText} left
                    </div>
                    {isFocused && isNeedsReauth ? (
                      <div className="inline-alert inline-alert--amber" role="alert">
                        <AlertCircle size={13} />
                        <span>Vui lòng bấm Re-authenticate để khôi phục phiên.</span>
                      </div>
                    ) : null}
                  </div>
                </div>

                <div className="agy-row-right">
                  <span className="agy-last-used">
                    {formatRelativeTime(acc.lastUsedAt)}
                  </span>

                  {isNeedsReauth ? (
                    <span className="reauth-pill">Needs re-auth</span>
                  ) : isActive ? (
                    <span className="active-pill">✓ Active</span>
                  ) : (
                    <button
                      type="button"
                      className="btn btn--sm"
                      data-testid={`agy-row-${acc.id}-swap-btn`}
                      disabled={swappingId !== null}
                      onClick={() => void handleSwap(acc.id)}
                    >
                      <ArrowLeftRight size={12} />
                      <span>{swappingId === acc.id ? "Swapping..." : "Swap"}</span>
                    </button>
                  )}

                  <div
                    className="row-menu-wrap"
                    ref={isMenuOpen ? menuContainerRef : undefined}
                  >
                    <button
                      type="button"
                      ref={registerMenuButton(acc.id)}
                      className="icon-btn icon-btn--ghost"
                      data-testid={`agy-row-${acc.id}-menu-btn`}
                      aria-label={`More actions for ${acc.email}`}
                      aria-haspopup="menu"
                      aria-expanded={isMenuOpen}
                      onClick={() => toggleMenu(acc.id)}
                    >
                      <MoreHorizontal size={15} />
                    </button>

                    {isMenuOpen ? (
                      <div className="dropdown-menu" role="menu">
                        <button
                          type="button"
                          role="menuitem"
                          className="dropdown-item"
                          data-testid="agy-row-menu-rename"
                          onClick={() => openAccountModal("rename", acc)}
                        >
                          Rename
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="dropdown-item"
                          data-testid="agy-row-menu-refresh"
                          disabled={!isActiveSlot}
                          title={
                            isActiveSlot
                              ? "Refresh active session quota"
                              : "Only the active agy CLI session can be refreshed directly"
                          }
                          onClick={() => void handleRefreshSingle(acc)}
                        >
                          Refresh quota
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="dropdown-item"
                          data-testid="agy-row-menu-reauth"
                          disabled={loginLaunchDisabled}
                          onClick={() =>
                            void handleStartLogin(
                              "reauth",
                              acc.id,
                              getMenuButton(acc.id),
                            )
                          }
                        >
                          Re-authenticate
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="dropdown-item dropdown-item--danger"
                          data-testid="agy-row-menu-delete"
                          onClick={() => openAccountModal("delete", acc)}
                        >
                          Remove from Switcher
                        </button>
                      </div>
                    ) : null}
                  </div>
                </div>
              </div>
            );
          })}
        </section>
      )}

      {loginWatch ? (
        <AgyLoginWatchModal
          watchState={loginWatch}
          activeAntigravityAccountId={snapshot.activeAntigravityAccountId}
          busy={loginWatchBusy}
          returnFocusElement={loginWatch.returnFocusElement}
          onCancelPending={async () => {
            if (loginWatchBusyRef.current) return;
            loginWatchBusyRef.current = true;
            setLoginWatchBusy(true);
            const pendingId = loginWatch.pendingId;
            try {
              const next = await api.cancelAntigravityLogin({ pendingId });
              if (mountedRef.current) {
                onCommitSnapshot(next);
                setLoginWatch((prev) =>
                  prev?.pendingId === pendingId ? null : prev,
                );
              }
            } catch (err: unknown) {
              if (mountedRef.current) {
                const payload = extractErrorPayload(err);
                if (payload.code === "ERR_NOT_FOUND") {
                  setLoginWatch((prev) =>
                    prev?.pendingId === pendingId ? null : prev,
                  );
                } else {
                  onShowAlert(
                    mapErrorToMessage("agy_login", payload),
                    "error",
                    true,
                  );
                }
              }
            } finally {
              loginWatchBusyRef.current = false;
              if (mountedRef.current) {
                setLoginWatchBusy(false);
              }
            }
          }}
          onRestorePrevious={async (previousAccountId) => {
            if (loginWatchBusyRef.current) return;
            loginWatchBusyRef.current = true;
            setLoginWatchBusy(true);
            const currentPendingId = loginWatch.pendingId;
            try {
              const res = await api.swapAntigravityAccount({
                accountId: previousAccountId,
              });
              if (mountedRef.current) {
                const safeReminder = redactSensitiveUiText(res.handoffReminder);
                onCommitSnapshot(res.snapshot);
                setHandoffBanner(safeReminder);
                setLoginWatch((prev) =>
                  prev?.pendingId === currentPendingId ? null : prev,
                );
                onShowAlert(safeReminder, "success");
              }
            } catch (err: unknown) {
              if (mountedRef.current) {
                const errMsg = mapErrorToMessage(
                  "agy_swap",
                  extractErrorPayload(err),
                );
                setLoginWatch((prev) =>
                  prev && prev.pendingId === currentPendingId
                    ? { ...prev, errorMessage: errMsg }
                    : prev,
                );
              }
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

      {activeModal?.kind === "rename" ? (
        <AgyRenameModal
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
                toolId: "antigravity",
                accountId: targetId,
                name,
              });
              if (mountedRef.current && modalSeqRef.current === seq) {
                onCommitSnapshot(next);
                setActiveModal(null);
              }
            } catch (err: unknown) {
              if (mountedRef.current && modalSeqRef.current === seq) {
                setModalError(
                  mapErrorToMessage("rename_account", extractErrorPayload(err)),
                );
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
        <AgyDeleteModal
          account={activeModal.account}
          submitting={modalBusy}
          serverError={modalError}
          returnFocusElement={activeModal.triggerEl}
          onConfirm={async () => {
            if (modalBusyRef.current) return;
            modalBusyRef.current = true;
            const seq = ++modalSeqRef.current;
            const targetId = activeModal.account.id;
            setModalBusy(true);
            setModalError(null);
            try {
              const next = await api.deleteAccount({
                toolId: "antigravity",
                accountId: targetId,
                deleteProfileData: true,
              });
              if (mountedRef.current && modalSeqRef.current === seq) {
                onCommitSnapshot(next);
                setActiveModal(null);
              }
            } catch (err: unknown) {
              if (mountedRef.current && modalSeqRef.current === seq) {
                setModalError(
                  mapErrorToMessage("delete_account", extractErrorPayload(err)),
                );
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
    </div>
  );
}
