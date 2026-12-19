import type { ReactNode } from "react";
import { ArrowDownToLine, BarChart3, CalendarClock, Cpu, Layers, Minus, Settings, Square, X, AlertCircle, CheckCircle2, Info, AlertTriangle } from "lucide-react";
import appIconUrl from "../assets/app-icon.svg";
import type { AppSnapshot, AppTab, WindowControlAction } from "../types";
import { getProxyStatusMeta } from "../utils/messages";

export type AlertBannerKind = "success" | "error" | "warning" | "info";

export interface AlertBannerState {
  id: string;
  kind: AlertBannerKind;
  message: string;
  persistent: boolean;
}

interface AppShellProps {
  snapshot: AppSnapshot;
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  onWindowControl: (action: WindowControlAction) => void;
  activeAlert: AlertBannerState | null;
  onDismissActiveAlert: () => void;
  visibleWarnings: string[];
  onDismissWarning: (warningText: string) => void;
  opsAlertCount?: number;
  children: ReactNode;
}

function getAgyRailSubtitle(snapshot: AppSnapshot): string {
  if (snapshot.platformCapabilities && !snapshot.platformCapabilities.supportsAgySwitch) {
    return snapshot.toolSetups.antigravity.detected ? "Manual mode" : "Not found";
  }
  const activeId = snapshot.activeAntigravityAccountId;
  if (!activeId) {
    return "Not signed in";
  }
  const active = snapshot.antigravityAccounts.find((a) => a.id === activeId);
  if (!active) {
    return "Not signed in";
  }
  const trimmedName = active.name.trim();
  if (trimmedName && trimmedName !== active.email) {
    return trimmedName;
  }
  const prefix = active.email.split("@")[0];
  return prefix || active.email;
}

function AlertIcon({ kind }: { kind: AlertBannerKind }) {
  switch (kind) {
    case "success":
      return <CheckCircle2 size={15} />;
    case "error":
      return <AlertCircle size={15} />;
    case "warning":
      return <AlertTriangle size={15} />;
    case "info":
      return <Info size={15} />;
  }
}

export function AppShell({
  snapshot,
  activeTab,
  onSelectTab,
  onWindowControl,
  activeAlert,
  onDismissActiveAlert,
  visibleWarnings,
  onDismissWarning,
  opsAlertCount = 0,
  children,
}: AppShellProps) {
  const { proxyConfig, proxyStatus } = snapshot;
  const proxyMeta = getProxyStatusMeta(proxyStatus, proxyConfig.port);
  const proxyStateLabel = proxyMeta.label;
  const proxySubline = proxyMeta.shellSubline;
  const { supportsCliUpdate } = snapshot.platformCapabilities;
  const hasCliUpdate =
    (supportsCliUpdate.codex && snapshot.toolSetups.codex.updateAvailable) ||
    (supportsCliUpdate.agy && snapshot.toolSetups.antigravity.updateAvailable);

  const activeMessage = activeAlert?.message ?? null;
  const dedupedWarnings = activeMessage
    ? visibleWarnings.filter((warning) => warning !== activeMessage)
    : visibleWarnings;
  const primaryWarning =
    !activeAlert && dedupedWarnings.length > 0 ? dedupedWarnings[0] : null;
  const secondaryWarnings = activeAlert
    ? dedupedWarnings
    : dedupedWarnings.slice(1);

  const usesNativeWindowControls =
    snapshot.platformCapabilities?.usesNativeWindowControls ?? false;
  const settingsSubtitle =
    snapshot.platformCapabilities?.os === "macos"
      ? "CLI & macOS"
      : "CLI & Windows";

  return (
    <div className="app-shell">
      <header className="titlebar">
        <div className="titlebar-brand" data-tauri-drag-region>
          <img
            src={appIconUrl}
            alt=""
            aria-hidden="true"
            className="brand-icon-img"
            width={20}
            height={20}
          />
          <span className="brand-name" data-tauri-drag-region>
            AI Switcher
          </span>
        </div>
        <div className="titlebar-drag-spacer" data-tauri-drag-region />
        {!usesNativeWindowControls ? (
          <div className="titlebar-controls">
            <button
              type="button"
              className="win-btn win-btn--tray"
              data-testid="win-hide-tray-btn"
              title="Minimize to tray"
              aria-label="Minimize to tray"
              onClick={() => onWindowControl("hide_to_tray")}
            >
              <ArrowDownToLine size={13} />
            </button>
            <button
              type="button"
              className="win-btn"
              data-testid="win-minimize-btn"
              aria-label="Minimize window"
              onClick={() => onWindowControl("minimize")}
            >
              <Minus size={14} />
            </button>
            <button
              type="button"
              className="win-btn"
              data-testid="win-maximize-btn"
              aria-label="Maximize or restore window"
              onClick={() => onWindowControl("maximize_toggle")}
            >
              <Square size={12} />
            </button>
            <button
              type="button"
              className="win-btn win-btn--close"
              data-testid="win-close-btn"
              aria-label="Close window"
              onClick={() => onWindowControl("close")}
            >
              <X size={14} />
            </button>
          </div>
        ) : null}
      </header>

      <div className="shell-body">
        <aside className="nav-rail" aria-label="Primary navigation">
          <div className="nav-section-label">OPERATIONS</div>
          <nav className="nav-list" aria-label="Operations navigation">
            <button
              type="button"
              className={`nav-item ${activeTab === "today" ? "nav-item--active" : ""}`}
              data-testid="nav-today-btn"
              aria-current={activeTab === "today" ? "page" : undefined}
              onClick={() => onSelectTab("today")}
            >
              <span className="nav-item-icon">
                <CalendarClock size={16} />
              </span>
              <span className="nav-item-text">
                <span className="nav-item-title-row">
                  <span className="nav-item-title">Today</span>
                  {opsAlertCount > 0 ? (
                    <span
                      className="nav-alert-badge tabular"
                      data-testid="nav-today-alert-badge"
                      aria-label={`${opsAlertCount} cảnh báo vận hành`}
                    >
                      {opsAlertCount}
                    </span>
                  ) : null}
                </span>
                <span className="nav-item-subtitle">Lịch &amp; sức khỏe</span>
              </span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeTab === "usage" ? "nav-item--active" : ""}`}
              data-testid="nav-usage-btn"
              aria-current={activeTab === "usage" ? "page" : undefined}
              onClick={() => onSelectTab("usage")}
            >
              <span className="nav-item-icon">
                <BarChart3 size={16} />
              </span>
              <span className="nav-item-text">
                <span className="nav-item-title-row">
                  <span className="nav-item-title">Usage</span>
                </span>
                <span className="nav-item-subtitle">Proxy telemetry</span>
              </span>
            </button>
          </nav>

          <div className="nav-section-label">PROVIDERS</div>
          <nav className="nav-list">
            <button
              type="button"
              className={`nav-item ${activeTab === "codex" ? "nav-item--active" : ""}`}
              data-testid="nav-codex-btn"
              aria-current={activeTab === "codex" ? "page" : undefined}
              onClick={() => onSelectTab("codex")}
            >
              <span className="nav-item-icon">
                <Cpu size={16} />
              </span>
              <span className="nav-item-text">
                <span className="nav-item-title-row">
                  <span className="nav-item-title">Codex</span>
                  <span
                    className={`status-dot status-dot--${proxyStatus.state}`}
                    aria-label={proxyStateLabel}
                  />
                </span>
                <span className="nav-item-subtitle">
                  {snapshot.enabledPoolCount} of {snapshot.totalCodexCount} in pool
                </span>
              </span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeTab === "antigravity" ? "nav-item--active" : ""}`}
              data-testid="nav-agy-btn"
              aria-current={activeTab === "antigravity" ? "page" : undefined}
              onClick={() => onSelectTab("antigravity")}
            >
              <span className="nav-item-icon">
                <Layers size={16} />
              </span>
              <span className="nav-item-text">
                <span className="nav-item-title-row">
                  <span className="nav-item-title">Antigravity</span>
                </span>
                <span className="nav-item-subtitle">{getAgyRailSubtitle(snapshot)}</span>
              </span>
            </button>
          </nav>

          <div className="proxy-dock" data-testid="nav-proxy-dock">
            <div className="proxy-dock-header">
              <span className={`status-dot status-dot--${proxyStatus.state}`} />
              <span className="proxy-dock-state">{proxyStateLabel}</span>
            </div>
            <div className="proxy-dock-endpoint mono tabular">
              127.0.0.1:{proxyConfig.port}
            </div>
            <div className="proxy-dock-serving" title={proxySubline}>
              {proxySubline}
            </div>
          </div>

          <div className="nav-footer">
            <button
              type="button"
              className={`nav-item nav-item--settings ${activeTab === "settings" ? "nav-item--active" : ""}`}
              data-testid="nav-settings-btn"
              aria-current={activeTab === "settings" ? "page" : undefined}
              onClick={() => onSelectTab("settings")}
            >
              <span className="nav-item-icon">
                <Settings size={16} />
              </span>
              <span className="nav-item-text">
                <span className="nav-item-title-row">
                  <span className="nav-item-title">Settings</span>
                  {hasCliUpdate ? (
                    <span
                      className="status-dot status-dot--update"
                      data-testid="nav-settings-update-dot"
                      aria-label="CLI update available"
                      title="CLI update available"
                    />
                  ) : null}
                </span>
                <span className="nav-item-subtitle">{settingsSubtitle}</span>
              </span>
            </button>
          </div>
        </aside>

        <main className="main-stage">
          {activeAlert ? (
            <div
              className={`alert-banner alert-banner--${activeAlert.kind}`}
              role="alert"
              data-testid="global-alert-banner"
            >
              <span className="alert-banner-icon">
                <AlertIcon kind={activeAlert.kind} />
              </span>
              <span className="alert-banner-text">{activeAlert.message}</span>
              <button
                type="button"
                className="icon-btn icon-btn--ghost alert-banner-close"
                data-testid="global-alert-close-btn"
                aria-label="Dismiss notification"
                onClick={onDismissActiveAlert}
              >
                <X size={14} />
              </button>
            </div>
          ) : null}

          {primaryWarning ? (
            <div
              className="alert-banner alert-banner--warning"
              role="alert"
              data-testid="global-alert-banner"
            >
              <span className="alert-banner-icon">
                <AlertTriangle size={15} />
              </span>
              <span className="alert-banner-text">{primaryWarning}</span>
              <button
                type="button"
                className="icon-btn icon-btn--ghost alert-banner-close"
                data-testid="global-alert-close-btn"
                aria-label="Dismiss startup warning"
                onClick={() => onDismissWarning(primaryWarning)}
              >
                <X size={14} />
              </button>
            </div>
          ) : null}

          {secondaryWarnings.map((warning, index) => (
            <div
              key={warning}
              className="alert-banner alert-banner--warning"
              role="alert"
              data-testid={`global-warning-banner-${index}`}
            >
              <span className="alert-banner-icon">
                <AlertTriangle size={15} />
              </span>
              <span className="alert-banner-text">{warning}</span>
              <button
                type="button"
                className="icon-btn icon-btn--ghost alert-banner-close"
                data-testid={`global-warning-close-${index}-btn`}
                aria-label="Dismiss startup warning"
                onClick={() => onDismissWarning(warning)}
              >
                <X size={14} />
              </button>
            </div>
          ))}

          <div className="stage-scroll">{children}</div>
        </main>
      </div>
    </div>
  );
}
