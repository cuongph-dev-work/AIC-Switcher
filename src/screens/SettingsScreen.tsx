import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpCircle,
  Copy,
  FolderOpen,
  RefreshCw,
  RotateCcw,
  Stethoscope,
  Trash2,
} from "lucide-react";
import type { AlertBannerKind } from "../components/AppShell";
import { AskAiBox } from "../components/AskAiBox";
import { OrphanModal } from "../components/OrphanModal";
import { api, extractErrorPayload } from "../tauri";
import type {
  AppSnapshot,
  CliSetupInfo,
  OrphanAccountDir,
  ToolId,
  UpdateSettingsRequest,
} from "../types";
import { executeCliToolUpdate, getCliUpdateButtonState } from "../utils/cliUpdate";
import { browseCliExecutable, copyTextToClipboard } from "../utils/mainWindowPlugins";
import { MESSAGES, mapErrorToMessage } from "../utils/messages";
import {
  checkNotificationPermission,
  requestNotificationPermission,
  type NotificationPermissionState,
} from "../utils/notifications";
import { validateProxyMaxBodyMb, validateProxyPort } from "../utils/validation";

interface SettingsScreenProps {
  snapshot: AppSnapshot;
  opsUnauthorized?: boolean;
  onOpsUnauthorized?: () => void;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onPatchSnapshot: (updater: (prev: AppSnapshot) => AppSnapshot) => void;
  onShowAlert: (message: string, kind: AlertBannerKind, persistent?: boolean) => void;
  onOpenDiagnostics?: (triggerEl?: HTMLElement | null) => void;
}

type BooleanSettingKey =
  | "allowLan"
  | "autoStartProxy"
  | "autoRefreshCodexOauth"
  | "launchOnStartup"
  | "minimizeToTrayOnClose";

function getMacosManualUpdateHint(
  toolId: "codex" | "antigravity",
  binaryPath: string | null,
): string {
  if (toolId !== "codex") {
    return "Update agy CLI manually via the official Antigravity installer.";
  }
  const pathLower = (binaryPath ?? "").toLowerCase();
  if (pathLower.includes("/.volta/")) {
    return "Update manually: volta install @openai/codex@latest";
  }
  if (pathLower.includes("/node_modules/")) {
    return "Update Codex using your npm global installation or reinstall npm.";
  }
  if (
    pathLower.includes("/opt/homebrew/") ||
    pathLower.includes("/cellar/") ||
    pathLower.includes("/usr/local/homebrew/")
  ) {
    return "Update manually: brew upgrade codex";
  }
  return "Update Codex using your original installer (Homebrew/Volta/npm).";
}

export function SettingsScreen({
  snapshot,
  opsUnauthorized = false,
  onOpsUnauthorized,
  onCommitSnapshot,
  onPatchSnapshot,
  onShowAlert,
  onOpenDiagnostics,
}: SettingsScreenProps) {
  const savedMaxBodyMb = Math.round(snapshot.proxyConfig.maxBodyBytes / 1_048_576);
  const platformOs = snapshot.platformCapabilities?.os ?? "windows";
  const isMac = platformOs === "macos";
  const supportsCliUpdate = snapshot.platformCapabilities?.supportsCliUpdate ?? {
    codex: true,
    agy: true,
  };
  const supportsNotifications =
    snapshot.platformCapabilities?.supportsNotifications ?? false;
  const [notifPermission, setNotifPermission] =
    useState<NotificationPermissionState>("unsupported");

  const [redetecting, setRedetecting] = useState(false);
  const [busyCliTools, setBusyCliTools] = useState<Set<ToolId>>(() => new Set());
  const [updatingCliTools, setUpdatingCliTools] = useState<Set<ToolId>>(() => new Set());
  const [cliError, setCliError] = useState<string | null>(null);

  const [portInput, setPortInput] = useState(String(snapshot.proxyConfig.port));
  const [portServerError, setPortServerError] = useState<string | null>(null);
  const [applyingPort, setApplyingPort] = useState(false);

  const [maxBodyInput, setMaxBodyInput] = useState(String(savedMaxBodyMb));
  const [maxBodyServerError, setMaxBodyServerError] = useState<string | null>(null);
  const [applyingMaxBody, setApplyingMaxBody] = useState(false);

  const [lanServerError, setLanServerError] = useState<string | null>(null);
  const [togglingKeys, setTogglingKeys] = useState<Set<string>>(() => new Set());

  const [scanningOrphans, setScanningOrphans] = useState(false);
  const [orphanModalOpen, setOrphanModalOpen] = useState(false);
  const [orphanItems, setOrphanItems] = useState<OrphanAccountDir[]>([]);
  const [deletingOrphanKeys, setDeletingOrphanKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const [orphanError, setOrphanError] = useState<string | null>(null);
  const [orphanReturnFocus, setOrphanReturnFocus] = useState<HTMLElement | null>(
    null,
  );

  const mountedRef = useRef(true);
  const redetectingRef = useRef(false);
  const busyCliToolsRef = useRef(new Set<ToolId>());
  const updatingCliToolsRef = useRef(new Set<ToolId>());
  const applyingPortRef = useRef(false);
  const applyingMaxBodyRef = useRef(false);
  const togglingKeysRef = useRef(new Set<string>());
  const scanningOrphansRef = useRef(false);
  const deletingOrphanKeysRef = useRef(new Set<string>());
  const orphanScanBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!isMac || !supportsNotifications) return;
    let active = true;
    void checkNotificationPermission().then((state) => {
      if (active && mountedRef.current) {
        setNotifPermission(state);
      }
    });
    return () => {
      active = false;
    };
  }, [isMac, supportsNotifications]);

  useEffect(() => {
    setPortInput(String(snapshot.proxyConfig.port));
    setPortServerError(null);
  }, [snapshot.proxyConfig.port]);

  useEffect(() => {
    setMaxBodyInput(String(savedMaxBodyMb));
    setMaxBodyServerError(null);
  }, [savedMaxBodyMb]);

  useEffect(() => {
    setLanServerError(null);
  }, [snapshot.proxyConfig.allowLan, snapshot.proxyConfig.port]);

  const portValidation = validateProxyPort(portInput);
  const portValidationError = !portValidation.ok ? portValidation.message : null;
  const canApplyPort =
    portValidation.ok &&
    portValidation.value !== snapshot.proxyConfig.port &&
    !applyingPort;

  const maxBodyValidation = validateProxyMaxBodyMb(maxBodyInput);
  const maxBodyValidationError = !maxBodyValidation.ok
    ? maxBodyValidation.message
    : null;
  const canApplyMaxBody =
    maxBodyValidation.ok &&
    maxBodyValidation.value !== savedMaxBodyMb &&
    !applyingMaxBody;

  const setCliToolBusy = (toolId: ToolId, busy: boolean) => {
    if (busy) {
      busyCliToolsRef.current.add(toolId);
    } else {
      busyCliToolsRef.current.delete(toolId);
    }
    if (mountedRef.current) {
      setBusyCliTools((prev) => {
        const next = new Set(prev);
        if (busy) {
          next.add(toolId);
        } else {
          next.delete(toolId);
        }
        return next;
      });
    }
  };

  const setCliToolUpdating = (toolId: ToolId, updating: boolean) => {
    if (updating) {
      updatingCliToolsRef.current.add(toolId);
    } else {
      updatingCliToolsRef.current.delete(toolId);
    }
    if (mountedRef.current) {
      setUpdatingCliTools((prev) => {
        const next = new Set(prev);
        if (updating) {
          next.add(toolId);
        } else {
          next.delete(toolId);
        }
        return next;
      });
    }
  };

  const handleRedetectCli = async () => {
    if (
      redetectingRef.current ||
      busyCliToolsRef.current.size > 0 ||
      updatingCliToolsRef.current.size > 0
    ) {
      return;
    }
    redetectingRef.current = true;
    setRedetecting(true);
    setCliError(null);
    try {
      const next = await api.detectCliSetups();
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const msg = mapErrorToMessage("settings_cli", extractErrorPayload(err));
      if (mountedRef.current) {
        setCliError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
    } finally {
      redetectingRef.current = false;
      if (mountedRef.current) {
        setRedetecting(false);
      }
    }
  };

  const handleBrowseCli = async (toolId: ToolId, setup: CliSetupInfo) => {
    if (
      busyCliToolsRef.current.has(toolId) ||
      updatingCliToolsRef.current.has(toolId) ||
      redetectingRef.current
    ) {
      return;
    }
    setCliToolBusy(toolId, true);
    setCliError(null);

    const title =
      toolId === "codex"
        ? "Select Codex CLI executable"
        : "Select Antigravity (agy) CLI executable";

    try {
      let picked: string | null = null;
      try {
        picked = await browseCliExecutable(title, setup.binaryPath, platformOs);
      } catch {
        onShowAlert("Failed to open file picker dialog.", "error", true);
        return;
      }
      if (!picked) return;

      const req: UpdateSettingsRequest =
        toolId === "codex"
          ? { codexBinaryPatch: { action: "manual", path: picked } }
          : { agyBinaryPatch: { action: "manual", path: picked } };
      const next = await api.updateAppSettings(req);
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onOpsUnauthorized?.();
        return;
      }
      const msg = mapErrorToMessage("settings_cli", payload);
      if (mountedRef.current) {
        setCliError(msg);
      }
      onShowAlert(msg, "error", true);
    } finally {
      setCliToolBusy(toolId, false);
    }
  };

  const handleResetCliAuto = async (toolId: ToolId) => {
    if (
      busyCliToolsRef.current.has(toolId) ||
      updatingCliToolsRef.current.has(toolId) ||
      redetectingRef.current
    ) {
      return;
    }
    setCliToolBusy(toolId, true);
    setCliError(null);
    try {
      const req: UpdateSettingsRequest =
        toolId === "codex"
          ? { codexBinaryPatch: { action: "auto" } }
          : { agyBinaryPatch: { action: "auto" } };
      const next = await api.updateAppSettings(req);
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onOpsUnauthorized?.();
        return;
      }
      const msg = mapErrorToMessage("settings_cli", payload);
      if (mountedRef.current) {
        setCliError(msg);
      }
      onShowAlert(msg, "error", true);
    } finally {
      setCliToolBusy(toolId, false);
    }
  };

  const handleUpdateCli = async (toolId: ToolId) => {
    await executeCliToolUpdate({
      toolId,
      setup: snapshot.toolSetups[toolId],
      updatingTools: updatingCliToolsRef.current,
      busyTools: busyCliToolsRef.current,
      redetecting: redetectingRef.current,
      onSetUpdating: setCliToolUpdating,
      onClearError: () => setCliError(null),
      onSetError: (msg) => setCliError(msg),
      onCommitSnapshot,
      onShowAlert,
      isMounted: () => mountedRef.current,
      invokeUpdate: (req) => api.updateCliTool(req),
    });
  };

  const handleApplyPort = async () => {
    if (
      applyingPortRef.current ||
      !portValidation.ok ||
      portValidation.value === snapshot.proxyConfig.port
    ) {
      return;
    }
    const targetPort = portValidation.value;
    applyingPortRef.current = true;
    setApplyingPort(true);
    setPortServerError(null);
    try {
      const next = await api.updateAppSettings({ proxyPort: targetPort });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onOpsUnauthorized?.();
        return;
      }
      const msg = mapErrorToMessage("settings_proxy_port", payload, {
        port: targetPort,
      });
      if (mountedRef.current) {
        setPortServerError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
    } finally {
      applyingPortRef.current = false;
      if (mountedRef.current) {
        setApplyingPort(false);
      }
    }
  };

  const handleApplyMaxBody = async () => {
    if (
      applyingMaxBodyRef.current ||
      !maxBodyValidation.ok ||
      maxBodyValidation.value === savedMaxBodyMb
    ) {
      return;
    }
    applyingMaxBodyRef.current = true;
    setApplyingMaxBody(true);
    setMaxBodyServerError(null);
    try {
      const next = await api.updateAppSettings({
        proxyMaxBodyMb: maxBodyValidation.value,
      });
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onOpsUnauthorized?.();
        return;
      }
      const msg = mapErrorToMessage("settings_proxy_max_body", payload);
      if (mountedRef.current) {
        setMaxBodyServerError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
    } finally {
      applyingMaxBodyRef.current = false;
      if (mountedRef.current) {
        setApplyingMaxBody(false);
      }
    }
  };

  const handleToggleSetting = async (
    key: BooleanSettingKey,
    nextValue: boolean,
  ) => {
    if (togglingKeysRef.current.has(key)) return;
    togglingKeysRef.current.add(key);
    setTogglingKeys((prev) => new Set(prev).add(key));
    if (key === "allowLan") {
      setLanServerError(null);
    }
    try {
      const req: UpdateSettingsRequest = { [key]: nextValue };
      const next = await api.updateAppSettings(req);
      onCommitSnapshot(next);
    } catch (err: unknown) {
      const payload = extractErrorPayload(err);
      if (payload.code === "ERR_UNAUTHORIZED") {
        onOpsUnauthorized?.();
        return;
      }
      const msg = mapErrorToMessage("settings_general", payload, {
        port: snapshot.proxyConfig.port,
      });
      if (key === "allowLan" && mountedRef.current) {
        setLanServerError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
    } finally {
      togglingKeysRef.current.delete(key);
      if (mountedRef.current) {
        setTogglingKeys((prev) => {
          const next = new Set(prev);
          next.delete(key);
          return next;
        });
      }
    }
  };

  const handleCopyLanUrl = async (url: string) => {
    try {
      await copyTextToClipboard(url);
      onShowAlert(MESSAGES.MSG39, "success");
    } catch {
      onShowAlert("Failed to copy LAN Endpoint to clipboard.", "error", true);
    }
  };

  const handleScanOrphans = async (triggerEl: HTMLElement | null) => {
    if (scanningOrphansRef.current) return;
    scanningOrphansRef.current = true;
    setOrphanReturnFocus(triggerEl ?? orphanScanBtnRef.current);
    setScanningOrphans(true);
    setOrphanError(null);
    try {
      const res = await api.scanOrphanProfileDirs();
      onPatchSnapshot((prev) => ({
        ...prev,
        orphanSummary: res.summary,
      }));
      if (mountedRef.current) {
        setOrphanItems(res.items);
        setOrphanModalOpen(true);
      }
    } catch (err: unknown) {
      onShowAlert(
        mapErrorToMessage("generic", extractErrorPayload(err)),
        "error",
        true,
      );
    } finally {
      scanningOrphansRef.current = false;
      if (mountedRef.current) {
        setScanningOrphans(false);
      }
    }
  };

  const handleDeleteOrphan = async (toolId: ToolId, id: string) => {
    const key = `${toolId}-${id}`;
    if (deletingOrphanKeysRef.current.has(key)) return;
    deletingOrphanKeysRef.current.add(key);
    setDeletingOrphanKeys((prev) => new Set(prev).add(key));
    setOrphanError(null);
    try {
      const res = await api.deleteOrphanProfileDir({ toolId, id });
      onPatchSnapshot((prev) => ({
        ...prev,
        orphanSummary: res.summary,
      }));
      if (mountedRef.current) {
        setOrphanItems(res.items);
      }
    } catch (err: unknown) {
      const msg = mapErrorToMessage("orphan_delete", extractErrorPayload(err));
      if (mountedRef.current) {
        setOrphanError(msg);
      } else {
        onShowAlert(msg, "error", true);
      }
    } finally {
      deletingOrphanKeysRef.current.delete(key);
      if (mountedRef.current) {
        setDeletingOrphanKeys((prev) => {
          const next = new Set(prev);
          next.delete(key);
          return next;
        });
      }
    }
  };

  const handlePortKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && canApplyPort) {
      e.preventDefault();
      void handleApplyPort();
    }
  };

  const handleMaxBodyKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && canApplyMaxBody) {
      e.preventDefault();
      void handleApplyMaxBody();
    }
  };

  const activePortError = portValidationError ?? portServerError;
  const activeMaxBodyError = maxBodyValidationError ?? maxBodyServerError;
  const { orphanSummary } = snapshot;

  const renderCliRow = (
    label: string,
    toolId: ToolId,
    setup: CliSetupInfo,
    updateTestId: string,
    outdatedBadgeTestId: string,
    browseTestId: string,
    resetTestId: string,
  ) => {
    const isUpdating = updatingCliTools.has(toolId);
    const rowBusy = busyCliTools.has(toolId) || isUpdating || redetecting;
    const canInAppUpdate =
      toolId === "codex" ? supportsCliUpdate.codex : supportsCliUpdate.agy;
    const manualHint = isMac ? getMacosManualUpdateHint(toolId, setup.binaryPath) : null;
    const updateBtn = getCliUpdateButtonState({
      toolId,
      setup,
      isUpdating,
      rowBusy,
    });
    return (
      <div className="settings-row">
        <div className="settings-row-info">
          <div className="agy-title-row">
            <span className="settings-row-label">{label}</span>
            <span className="plan-pill">
              {setup.detected ? `${setup.source} · ${setup.version ?? "ok"}` : "Not found"}
            </span>
            {canInAppUpdate &&
            setup.detected &&
            setup.updateAvailable &&
            setup.latestVersion ? (
              <span
                className="plan-pill plan-pill--update mono tabular"
                data-testid={outdatedBadgeTestId}
              >
                Update v{setup.latestVersion}
              </span>
            ) : null}
          </div>
          <div
            className="settings-path-line mono"
            title={setup.binaryPath ?? "No executable detected"}
          >
            {setup.binaryPath ?? "No executable detected"}
          </div>
          {!canInAppUpdate && setup.detected && manualHint ? (
            <span className="settings-row-desc">{manualHint}</span>
          ) : null}
        </div>
        <div className="settings-row-controls">
          {canInAppUpdate && updateBtn.visible ? (
            <button
              type="button"
              className={`btn btn--sm${updateBtn.isPrimary ? " btn--primary" : ""}`}
              data-testid={updateTestId}
              disabled={updateBtn.disabled}
              onClick={() => void handleUpdateCli(toolId)}
            >
              {isUpdating ? (
                <RefreshCw size={12} className="spin" />
              ) : (
                <ArrowUpCircle size={12} />
              )}
              <span>{isUpdating ? "Updating..." : "Update"}</span>
            </button>
          ) : null}
          <button
            type="button"
            className="btn btn--sm"
            data-testid={browseTestId}
            disabled={rowBusy}
            onClick={() => void handleBrowseCli(toolId, setup)}
          >
            <FolderOpen size={12} />
            <span>Browse</span>
          </button>
          <button
            type="button"
            className="btn btn--sm"
            data-testid={resetTestId}
            disabled={rowBusy}
            onClick={() => void handleResetCliAuto(toolId)}
          >
            <RotateCcw size={12} />
            <span>Auto</span>
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="screen-root" data-testid="settings-screen-root">
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">
            {isMac
              ? "CLI paths, Local Codex Proxy, and macOS integration"
              : "CLI paths, Local Codex Proxy, and Windows integration"}
          </p>
        </div>
        {onOpenDiagnostics ? (
          <div className="page-actions">
            <button
              type="button"
              className="btn"
              data-testid="settings-diagnostics-btn"
              disabled={opsUnauthorized}
              onClick={(e) => onOpenDiagnostics(e.currentTarget)}
            >
              <Stethoscope size={13} />
              <span>Chẩn đoán</span>
            </button>
          </div>
        ) : null}
      </div>

      {/* Group 1: CLI executables */}
      <section className="card settings-group" aria-label="CLI executables">
        <div className="settings-group-header">
          <h2 className="settings-group-title">CLI executables</h2>
          <button
            type="button"
            className="btn btn--sm"
            data-testid="settings-redetect-cli-btn"
            disabled={redetecting || busyCliTools.size > 0 || updatingCliTools.size > 0}
            onClick={() => void handleRedetectCli()}
          >
            <RefreshCw size={12} className={redetecting ? "spin" : undefined} />
            <span>Re-detect CLIs</span>
          </button>
        </div>

        {renderCliRow(
          "Codex CLI",
          "codex",
          snapshot.toolSetups.codex,
          "settings-update-codex-btn",
          "settings-codex-outdated-badge",
          "settings-browse-codex-btn",
          "settings-reset-codex-btn",
        )}

        {renderCliRow(
          "Antigravity CLI (agy)",
          "antigravity",
          snapshot.toolSetups.antigravity,
          "settings-update-agy-btn",
          "settings-agy-outdated-badge",
          "settings-browse-agy-btn",
          "settings-reset-agy-btn",
        )}

        {cliError ? (
          <div className="inline-alert" role="alert">
            <AlertCircle size={14} />
            <span>{cliError}</span>
          </div>
        ) : null}

        <AskAiBox
          kind="install"
          compact
          opsUnauthorized={opsUnauthorized}
          onUnauthorized={onOpsUnauthorized}
        />
      </section>

      {/* Group 2: Codex Local Proxy */}
      <section className="card settings-group" aria-label="Codex Local Proxy">
        <div className="settings-group-header">
          <h2 className="settings-group-title">Codex Local Proxy</h2>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <label
              htmlFor="proxy-port-input"
              className="settings-row-label"
            >
              Proxy port (127.0.0.1)
            </label>
            <span className="settings-row-desc">
              Loopback IPv4 port in range 1024–65535 (default 8783).
            </span>
            {activePortError ? (
              <div className="inline-alert" role="alert">
                <AlertCircle size={13} />
                <span>{activePortError}</span>
              </div>
            ) : null}
          </div>
          <div className="settings-row-controls">
            <input
              id="proxy-port-input"
              type="text"
              inputMode="numeric"
              className="text-input text-input--well mono tabular settings-inline-input"
              data-testid="settings-proxy-port-input"
              value={portInput}
              onChange={(e) => {
                setPortInput(e.target.value);
                if (portServerError) setPortServerError(null);
              }}
              onKeyDown={handlePortKeyDown}
              disabled={applyingPort}
            />
            <button
              type="button"
              className="btn btn--primary btn--sm"
              data-testid="settings-proxy-port-apply-btn"
              disabled={!canApplyPort}
              onClick={() => void handleApplyPort()}
            >
              Apply
            </button>
          </div>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <label
              htmlFor="proxy-max-body-input"
              className="settings-row-label"
            >
              Max request body (MB)
            </label>
            <span className="settings-row-desc">
              Supports gzip / zstd · 2–256 MB
            </span>
            {activeMaxBodyError ? (
              <div className="inline-alert" role="alert">
                <AlertCircle size={13} />
                <span>{activeMaxBodyError}</span>
              </div>
            ) : null}
          </div>
          <div className="settings-row-controls">
            <input
              id="proxy-max-body-input"
              type="text"
              inputMode="numeric"
              className="text-input text-input--well mono tabular settings-inline-input"
              data-testid="settings-proxy-max-body-input"
              value={maxBodyInput}
              onChange={(e) => {
                setMaxBodyInput(e.target.value);
                if (maxBodyServerError) setMaxBodyServerError(null);
              }}
              onKeyDown={handleMaxBodyKeyDown}
              disabled={applyingMaxBody}
            />
            <button
              type="button"
              className="btn btn--primary btn--sm"
              data-testid="settings-proxy-max-body-apply-btn"
              disabled={!canApplyMaxBody}
              onClick={() => void handleApplyMaxBody()}
            >
              Apply
            </button>
          </div>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">Allow LAN access</span>
            <span className="settings-row-desc">
              Bind 0.0.0.0 on local port for RFC 1918 devices on your local network (default OFF).
            </span>
            {lanServerError ? (
              <div className="inline-alert" role="alert">
                <AlertCircle size={13} />
                <span>{lanServerError}</span>
              </div>
            ) : null}
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={snapshot.proxyConfig.allowLan}
            aria-label="Allow LAN access"
            data-testid="settings-allow-lan-toggle"
            className={`switch ${snapshot.proxyConfig.allowLan ? "switch--on" : ""}`}
            disabled={opsUnauthorized || togglingKeys.has("allowLan")}
            onClick={() =>
              void handleToggleSetting("allowLan", !snapshot.proxyConfig.allowLan)
            }
          >
            <span className="switch-thumb" />
          </button>
        </div>

        {snapshot.proxyConfig.allowLan ? (
          <div className="settings-lan-panel">
            <div
              className="inline-alert inline-alert--warning settings-lan-warning"
              data-testid="settings-lan-warning-banner"
            >
              <AlertTriangle size={14} />
              <span>
                Proxy chạy qua <strong>HTTP không mã hóa trên mạng nội bộ</strong> (chỉ nhận IP dải RFC 1918 và bắt buộc API key cho mọi route kể cả /health). Hãy mở cổng TCP {snapshot.proxyConfig.port} trên {isMac ? "macOS Firewall" : "Windows Defender Firewall"} nếu thiết bị khác trong LAN không kết nối được.
              </span>
            </div>

            {snapshot.proxyStatus.lanBaseUrls.length > 0 ? (
              <div className="settings-lan-urls" data-testid="settings-lan-urls">
                {snapshot.proxyStatus.lanBaseUrls.map((url, index) => (
                  <div key={url} className="settings-lan-url-row">
                    <code className="settings-lan-url-text mono tabular" title={url}>
                      {url}
                    </code>
                    <button
                      type="button"
                      className="btn btn--sm"
                      data-testid={`settings-lan-url-copy-${index}-btn`}
                      aria-label={`Copy LAN endpoint ${url}`}
                      onClick={() => void handleCopyLanUrl(url)}
                    >
                      <Copy size={12} />
                      <span>Copy</span>
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="settings-lan-empty" data-testid="settings-lan-urls-empty">
                Không tìm thấy địa chỉ mạng nội bộ (RFC 1918) đang hoạt động trên máy.
              </div>
            )}
          </div>
        ) : null}

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">Auto-start proxy</span>
            <span className="settings-row-desc">
              Start Local Codex Proxy automatically when AI Switcher launches (default ON).
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={snapshot.settings.autoStartProxy}
            aria-label="Auto-start proxy"
            data-testid="settings-autostart-proxy-toggle"
            className={`switch ${snapshot.settings.autoStartProxy ? "switch--on" : ""}`}
            disabled={togglingKeys.has("autoStartProxy")}
            onClick={() =>
              void handleToggleSetting(
                "autoStartProxy",
                !snapshot.settings.autoStartProxy,
              )
            }
          >
            <span className="switch-thumb" />
          </button>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">Auto-refresh Codex OAuth</span>
            <span className="settings-row-desc">
              Automatically refresh expiring tokens for isolated Codex profiles only (never touches ~/.codex).
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={snapshot.settings.autoRefreshCodexOauth}
            aria-label="Auto-refresh Codex OAuth"
            data-testid="settings-autorefresh-oauth-toggle"
            className={`switch ${
              snapshot.settings.autoRefreshCodexOauth ? "switch--on" : ""
            }`}
            disabled={togglingKeys.has("autoRefreshCodexOauth")}
            onClick={() =>
              void handleToggleSetting(
                "autoRefreshCodexOauth",
                !snapshot.settings.autoRefreshCodexOauth,
              )
            }
          >
            <span className="switch-thumb" />
          </button>
        </div>
      </section>

      {/* Group 3: Platform & storage */}
      <section
        className="card settings-group"
        aria-label={isMac ? "macOS and storage" : "Windows and storage"}
      >
        <div className="settings-group-header">
          <h2 className="settings-group-title">
            {isMac ? "macOS & storage" : "Windows & storage"}
          </h2>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">
              {isMac ? "Launch at Login" : "Launch on Windows startup"}
            </span>
            <span className="settings-row-desc">
              {isMac
                ? "Register macOS LaunchAgent to start minimized in the menu bar."
                : "Register HKCU startup entry to start minimized in the system tray."}
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={snapshot.settings.launchOnStartup}
            aria-label={isMac ? "Launch at Login" : "Launch on Windows startup"}
            data-testid="settings-windows-startup-toggle"
            className={`switch ${
              snapshot.settings.launchOnStartup ? "switch--on" : ""
            }`}
            disabled={togglingKeys.has("launchOnStartup")}
            onClick={() =>
              void handleToggleSetting(
                "launchOnStartup",
                !snapshot.settings.launchOnStartup,
              )
            }
          >
            <span className="switch-thumb" />
          </button>
        </div>

        {isMac && supportsNotifications ? (
          <div className="settings-row">
            <div className="settings-row-info">
              <span className="settings-row-label">Desktop notifications</span>
              <span className="settings-row-desc">
                Alert on failover, expired logins, low quota, and missed schedule recovery ({notifPermission}).
              </span>
            </div>
            <div className="settings-row-controls">
              <button
                type="button"
                className="btn btn--sm"
                data-testid="settings-enable-notifications-btn"
                disabled={notifPermission === "granted"}
                onClick={() => {
                  void requestNotificationPermission().then((next) => {
                    if (mountedRef.current) {
                      setNotifPermission(next);
                    }
                  });
                }}
              >
                <span>
                  {notifPermission === "granted"
                    ? "Enabled"
                    : "Enable notifications"}
                </span>
              </button>
            </div>
          </div>
        ) : null}

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">
              {isMac ? "Minimize to menu bar on close" : "Minimize to system tray on close"}
            </span>
            <span className="settings-row-desc">
              Keep Codex Local Proxy running in the background when closing the main window.
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={snapshot.settings.minimizeToTrayOnClose}
            aria-label={
              isMac ? "Minimize to menu bar on close" : "Minimize to system tray on close"
            }
            data-testid="settings-minimize-tray-toggle"
            className={`switch ${
              snapshot.settings.minimizeToTrayOnClose ? "switch--on" : ""
            }`}
            disabled={togglingKeys.has("minimizeToTrayOnClose")}
            onClick={() =>
              void handleToggleSetting(
                "minimizeToTrayOnClose",
                !snapshot.settings.minimizeToTrayOnClose,
              )
            }
          >
            <span className="switch-thumb" />
          </button>
        </div>

        <div className="settings-row">
          <div className="settings-row-info">
            <span className="settings-row-label">Orphan profile directories</span>
            <span
              className="settings-row-desc mono tabular"
              data-testid="settings-orphan-summary"
            >
              {orphanSummary.count} orphan dir(s) · {orphanSummary.totalSizeLabel}
            </span>
          </div>
          <div className="settings-row-controls">
            <button
              ref={orphanScanBtnRef}
              type="button"
              className="btn btn--sm"
              data-testid="settings-orphan-scan-btn"
              disabled={scanningOrphans}
              onClick={(e) => void handleScanOrphans(e.currentTarget)}
            >
              <Trash2 size={12} />
              <span>{scanningOrphans ? "Scanning..." : "Scan"}</span>
            </button>
          </div>
        </div>
      </section>

      {orphanModalOpen ? (
        <OrphanModal
          items={orphanItems}
          summary={orphanSummary}
          deletingKeys={deletingOrphanKeys}
          serverError={orphanError}
          returnFocusElement={orphanReturnFocus ?? orphanScanBtnRef.current}
          onDeleteOrphan={handleDeleteOrphan}
          onClose={() => {
            if (deletingOrphanKeysRef.current.size === 0) {
              setOrphanModalOpen(false);
            }
          }}
        />
      ) : null}
    </div>
  );
}
