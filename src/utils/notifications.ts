import {
  isPermissionGranted,
  requestPermission,
  sendNotification,
} from "@tauri-apps/plugin-notification";
import { extractErrorPayload, isTauriRuntime } from "../tauri";
import type { TodayView } from "../types";

export async function checkWindowsNotificationPermission(): Promise<
  "granted" | "denied" | "unsupported"
> {
  if (!isTauriRuntime()) {
    return "unsupported";
  }
  try {
    const granted = await isPermissionGranted();
    return granted ? "granted" : "denied";
  } catch {
    return "unsupported";
  }
}

export async function sendWindowsNotification(
  title: string,
  body: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  try {
    let granted = await isPermissionGranted();
    if (!granted) {
      const permission = await requestPermission();
      granted = permission === "granted";
    }
    if (granted) {
      sendNotification({ title, body });
    }
  } catch {
    // Notification plugin errors must not disrupt swap UX
  }
}

export interface OpsToastActivationDeps {
  alertId: string;
  openMain: () => Promise<unknown>;
  fetchToday: () => Promise<TodayView>;
  onSelectToday: () => void;
  onTodayLoaded?: (today: TodayView) => void;
  onFocusAlert: (alertId: string | null) => void;
  onUnauthorized?: () => void;
}

export async function resolveOpsToastActivation(
  deps: OpsToastActivationDeps,
): Promise<{ focusedAlertId: string | null; unauthorized: boolean }> {
  try {
    await deps.openMain();
  } catch {
    // Non-fatal in browser dev mode if window handle call fails
  }
  deps.onSelectToday();

  try {
    const today = await deps.fetchToday();
    deps.onTodayLoaded?.(today);
    const exists = today.alerts.some((item) => item.id === deps.alertId);
    const focusedAlertId = exists ? deps.alertId : null;
    deps.onFocusAlert(focusedAlertId);
    return { focusedAlertId, unauthorized: false };
  } catch (err: unknown) {
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      deps.onFocusAlert(null);
      deps.onUnauthorized?.();
      return { focusedAlertId: null, unauthorized: true };
    }
    deps.onFocusAlert(null);
    return { focusedAlertId: null, unauthorized: false };
  }
}
