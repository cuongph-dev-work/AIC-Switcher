import {
  isPermissionGranted,
  requestPermission,
  sendNotification,
} from "@tauri-apps/plugin-notification";
import { extractErrorPayload, isTauriRuntime } from "../tauri";
import type { TodayView } from "../types";

export type NotificationPermissionState = "granted" | "denied" | "unsupported";

export async function checkNotificationPermission(): Promise<NotificationPermissionState> {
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

export async function requestNotificationPermission(): Promise<NotificationPermissionState> {
  if (!isTauriRuntime()) {
    return "unsupported";
  }
  try {
    if (await isPermissionGranted()) {
      return "granted";
    }
    const permission = await requestPermission();
    return permission === "granted" ? "granted" : "denied";
  } catch {
    return "unsupported";
  }
}

export async function sendDesktopNotification(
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
    // Notification plugin errors must not disrupt app flow
  }
}

export async function sendDesktopNotificationIfGranted(
  title: string,
  body: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  try {
    if (await isPermissionGranted()) {
      sendNotification({ title, body });
    }
  } catch {
    // Ignore notification errors in background events
  }
}

export const checkWindowsNotificationPermission = checkNotificationPermission;
export const sendWindowsNotification = sendDesktopNotification;

export interface OpsToastActivationDeps {
  alertId: string;
  openMain: () => Promise<unknown>;
  fetchToday: () => Promise<TodayView>;
  onSelectToday: () => void;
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
  try {
    const today = await deps.fetchToday();
    const exists = today.alerts.some((item) => item.id === deps.alertId);
    const focusedAlertId = exists ? deps.alertId : null;
    deps.onSelectToday();
    deps.onFocusAlert(focusedAlertId);
    return { focusedAlertId, unauthorized: false };
  } catch (err: unknown) {
    const payload = extractErrorPayload(err);
    if (payload.code === "ERR_UNAUTHORIZED") {
      deps.onFocusAlert(null);
      deps.onUnauthorized?.();
      return { focusedAlertId: null, unauthorized: true };
    }
    deps.onSelectToday();
    deps.onFocusAlert(null);
    return { focusedAlertId: null, unauthorized: false };
  }
}
