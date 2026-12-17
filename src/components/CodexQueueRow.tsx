import type { DragEvent, KeyboardEvent, RefObject } from "react";
import { ArrowDown, ArrowUp, GripVertical, MoreHorizontal, Zap } from "lucide-react";
import type { CodexAccount, ProxyConfig, ProxyStatus } from "../types";
import {
  canPrimeNow,
  codexFiveHourTone,
  codexWeeklyTone,
  getCodexRowStatus,
} from "../utils/quota";
import { CodexStackedQuota } from "./CodexStackedQuota";

interface CodexQueueRowProps {
  account: CodexAccount;
  index: number;
  totalCount: number;
  proxyConfig: ProxyConfig;
  proxyStatus: ProxyStatus;
  nowMs: number;
  primingAccountId: string | null;
  startingLogin: boolean;
  reordering: boolean;
  togglingPool: boolean;
  isMenuOpen: boolean;
  isDragOver: boolean;
  menuContainerRef: RefObject<HTMLDivElement>;
  registerMenuButton: (id: string) => (el: HTMLButtonElement | null) => void;
  onMoveByDelta: (accountId: string, delta: -1 | 1) => void;
  onReorderKeyDown: (e: KeyboardEvent<HTMLElement>, accountId: string) => void;
  onDragStart: (e: DragEvent<HTMLElement>, accountId: string) => void;
  onDragEnd: () => void;
  onDragOver: (e: DragEvent<HTMLDivElement>, accountId: string) => void;
  onDragLeave: (accountId: string) => void;
  onDrop: (e: DragEvent<HTMLDivElement>, accountId: string) => void;
  onRelogin: (accountId: string, triggerEl: HTMLElement) => void;
  onPrimeNow: (account: CodexAccount) => void;
  onPoolToggle: (account: CodexAccount) => void;
  onToggleMenu: (accountId: string) => void;
  onOpenWeeklyLock: (account: CodexAccount) => void;
  onOpenSchedule?: (account: CodexAccount, triggerEl: HTMLElement) => void;
  onOpenRename: (account: CodexAccount) => void;
  onRefreshSingle: (account: CodexAccount) => void;
  onOpenDelete: (account: CodexAccount) => void;
}

export function CodexQueueRow({
  account,
  index,
  totalCount,
  proxyConfig,
  proxyStatus,
  nowMs,
  primingAccountId,
  startingLogin,
  reordering,
  togglingPool,
  isMenuOpen,
  isDragOver,
  menuContainerRef,
  registerMenuButton,
  onMoveByDelta,
  onReorderKeyDown,
  onDragStart,
  onDragEnd,
  onDragOver,
  onDragLeave,
  onDrop,
  onRelogin,
  onPrimeNow,
  onPoolToggle,
  onToggleMenu,
  onOpenWeeklyLock,
  onOpenSchedule,
  onOpenRename,
  onRefreshSingle,
  onOpenDelete,
}: CodexQueueRowProps) {
  const rowStatus = getCodexRowStatus(account, proxyConfig, proxyStatus, nowMs);
  const hasError = Boolean(account.quota?.error);
  const weeklyLocked = Boolean(
    account.weeklyLock?.enabled && account.weeklyLock.locked,
  );
  const fiveHourPres = codexFiveHourTone(
    account.quota?.fiveHour.remainingPct,
    proxyConfig.failoverRemainingPct,
    weeklyLocked,
    hasError,
  );
  const weeklyPres = codexWeeklyTone(
    account.quota?.weekly.remainingPct,
    account.weeklyLock,
    hasError,
  );
  const showPrime = canPrimeNow(account, proxyStatus);
  const isPriming = primingAccountId === account.id;
  const isLast = index === totalCount - 1;
  const isServing = rowStatus.kind === "serving";

  return (
    <div
      className={[
        "queue-row",
        isServing ? "queue-row--serving" : "",
        isLast ? "queue-row--last" : "",
        isDragOver ? "queue-row--drag-over" : "",
      ]
        .filter(Boolean)
        .join(" ")}
      onDragOver={(e) => onDragOver(e, account.id)}
      onDragLeave={() => onDragLeave(account.id)}
      onDrop={(e) => onDrop(e, account.id)}
    >
      <div className="order-cell">
        <div
          role="button"
          tabIndex={0}
          draggable={!reordering}
          data-testid={`codex-row-${account.id}-reorder`}
          className="reorder-handle mono tabular"
          aria-label={`Reorder ${account.name} (position ${account.order}). Press Alt+Up or Alt+Down.`}
          onKeyDown={(e) => onReorderKeyDown(e, account.id)}
          onDragStart={(e) => onDragStart(e, account.id)}
          onDragEnd={onDragEnd}
        >
          <GripVertical size={11} />
          <span>{account.order}</span>
        </div>
        <div className="reorder-arrows">
          <button
            type="button"
            className="micro-arrow-btn"
            aria-label={`Move ${account.name} up`}
            disabled={index === 0 || reordering}
            onClick={() => onMoveByDelta(account.id, -1)}
          >
            <ArrowUp size={10} />
          </button>
          <button
            type="button"
            className="micro-arrow-btn"
            aria-label={`Move ${account.name} down`}
            disabled={index === totalCount - 1 || reordering}
            onClick={() => onMoveByDelta(account.id, 1)}
          >
            <ArrowDown size={10} />
          </button>
        </div>
      </div>

      <div className="account-cell">
        <div className="account-name-row">
          <span className="account-name" title={account.name}>
            {account.name}
          </span>
          {account.plan ? <span className="plan-pill">{account.plan}</span> : null}
          {account.isDefault ? <span className="plan-pill">Default</span> : null}
        </div>
        {account.email ? (
          <span
            className="account-email mono"
            title={account.email}
            data-testid={`codex-row-${account.id}-email`}
          >
            {account.email}
          </span>
        ) : null}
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
              data-testid={`codex-row-${account.id}-relogin-btn`}
              disabled={startingLogin}
              onClick={(e) => onRelogin(account.id, e.currentTarget)}
            >
              Re-login
            </button>
          ) : null}
          {showPrime ? (
            <button
              type="button"
              className="btn btn--sm"
              data-testid={`codex-row-${account.id}-prime-btn`}
              disabled={primingAccountId !== null}
              onClick={() => onPrimeNow(account)}
            >
              <Zap size={11} />
              <span>{isPriming ? "Priming..." : "Prime now"}</span>
            </button>
          ) : null}
        </div>
      </div>

      <CodexStackedQuota
        accountId={account.id}
        fiveHourPresentation={fiveHourPres}
        fiveHourWindow={account.quota?.fiveHour}
        weeklyPresentation={weeklyPres}
        weeklyWindow={account.quota?.weekly}
        quotaError={account.quota?.error}
        failoverRemainingPct={proxyConfig.failoverRemainingPct}
        nowMs={nowMs}
      />

      <div>
        <button
          type="button"
          role="switch"
          aria-checked={account.poolEnabled}
          aria-label={`Include ${account.name} in pool`}
          data-testid={`codex-row-${account.id}-pool-toggle`}
          className={`switch ${account.poolEnabled ? "switch--on" : ""}`}
          disabled={rowStatus.poolDisabled || togglingPool}
          onClick={() => onPoolToggle(account)}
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
          ref={registerMenuButton(account.id)}
          className="icon-btn icon-btn--ghost"
          data-testid={`codex-row-${account.id}-menu-btn`}
          aria-label={`More actions for ${account.name}`}
          aria-haspopup="menu"
          aria-expanded={isMenuOpen}
          onClick={() => onToggleMenu(account.id)}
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
              onClick={() => onOpenWeeklyLock(account)}
            >
              Weekly lock
            </button>
            {onOpenSchedule ? (
              <button
                type="button"
                role="menuitem"
                className="dropdown-item"
                data-testid="codex-row-menu-schedule"
                onClick={(e) => onOpenSchedule(account, e.currentTarget)}
              >
                Lịch đánh thức
              </button>
            ) : null}
            <button
              type="button"
              role="menuitem"
              className="dropdown-item"
              data-testid="codex-row-menu-rename"
              onClick={() => onOpenRename(account)}
            >
              Rename
            </button>
            <button
              type="button"
              role="menuitem"
              className="dropdown-item"
              data-testid="codex-row-menu-refresh"
              onClick={() => onRefreshSingle(account)}
            >
              Refresh quota
            </button>
            <button
              type="button"
              role="menuitem"
              className="dropdown-item dropdown-item--danger"
              data-testid="codex-row-menu-delete"
              onClick={() => onOpenDelete(account)}
            >
              Delete
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
