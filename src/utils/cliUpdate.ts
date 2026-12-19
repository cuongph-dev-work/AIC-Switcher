import { extractErrorPayload } from "../tauri";
import type {
  AppSnapshot,
  CliSetupInfo,
  ToolId,
  UpdateCliRequest,
  UpdateCliResponse,
} from "../types";
import { mapErrorToMessage } from "./messages";

export interface CliUpdateButtonStateParams {
  toolId: ToolId;
  setup: CliSetupInfo;
  isUpdating: boolean;
  rowBusy: boolean;
}

export interface CliUpdateButtonState {
  visible: boolean;
  disabled: boolean;
  isPrimary: boolean;
}

export interface ExecuteCliToolUpdateParams {
  toolId: ToolId;
  setup: CliSetupInfo;
  updatingTools: ReadonlySet<ToolId>;
  busyTools: ReadonlySet<ToolId>;
  redetecting: boolean;
  onSetUpdating: (toolId: ToolId, updating: boolean) => void;
  onClearError: () => void;
  onSetError: (message: string) => void;
  onCommitSnapshot: (snapshot: AppSnapshot) => void;
  onShowAlert: (message: string, kind: "success" | "error", persistent?: boolean) => void;
  isMounted: () => boolean;
  invokeUpdate: (req: UpdateCliRequest) => Promise<UpdateCliResponse>;
}

/**
 * Returns whether the given tool is eligible to start a CMD-27 update check/install right now.
 * Codex requires both a detected executable and an available update; Antigravity allows manual update whenever detected.
 */
export function canTriggerCliUpdate(toolId: ToolId, setup: CliSetupInfo): boolean {
  if (!setup.detected) {
    return false;
  }
  return toolId === "antigravity" || setup.updateAvailable;
}

/**
 * Computes semantic UI visibility, disabled state, and primary emphasis for the CLI Update button.
 */
export function getCliUpdateButtonState(
  params: CliUpdateButtonStateParams,
): CliUpdateButtonState {
  const canUpdate = canTriggerCliUpdate(params.toolId, params.setup);
  const visible = params.toolId === "antigravity" || canUpdate || params.isUpdating;
  const disabled = !canUpdate || params.isUpdating || params.rowBusy;
  const isPrimary =
    (params.setup.detected && params.setup.updateAvailable) ||
    (params.toolId === "codex" && params.isUpdating);
  return {
    visible,
    disabled,
    isPrimary,
  };
}

/**
 * Executes a guarded CMD-27 CLI update and guarantees updating state is cleared even if snapshot state flips mid-flight.
 */
export async function executeCliToolUpdate(
  params: ExecuteCliToolUpdateParams,
): Promise<boolean> {
  if (
    params.updatingTools.has(params.toolId) ||
    params.busyTools.has(params.toolId) ||
    params.redetecting ||
    !canTriggerCliUpdate(params.toolId, params.setup)
  ) {
    return false;
  }

  params.onSetUpdating(params.toolId, true);
  params.onClearError();
  try {
    const res = await params.invokeUpdate({ toolId: params.toolId });
    params.onCommitSnapshot(res.snapshot);
    params.onShowAlert(res.message, "success", false);
    return true;
  } catch (err: unknown) {
    const msg = mapErrorToMessage("settings_cli_update", extractErrorPayload(err));
    if (params.isMounted()) {
      params.onSetError(msg);
    }
    params.onShowAlert(msg, "error", true);
    return false;
  } finally {
    params.onSetUpdating(params.toolId, false);
  }
}
