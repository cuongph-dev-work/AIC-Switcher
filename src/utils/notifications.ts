import {
  isPermissionGranted,
  requestPermission,
  sendNotification,
} from "@tauri-apps/plugin-notification";
import { isTauriRuntime } from "../tauri";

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
