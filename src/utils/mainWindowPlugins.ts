import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { open as openFileDialog } from "@tauri-apps/plugin-dialog";
import { isTauriRuntime } from "../tauri";

export async function copyTextToClipboard(text: string): Promise<void> {
  if (isTauriRuntime()) {
    await writeText(text);
    return;
  }
  if (typeof navigator !== "undefined" && navigator.clipboard) {
    await navigator.clipboard.writeText(text);
    return;
  }
  throw new Error("Clipboard API unavailable");
}

export async function copyPreviewWithFallback(
  text: string,
  copyFn: (value: string) => Promise<void> = copyTextToClipboard,
): Promise<{ copied: boolean; errorMessage: string | null }> {
  try {
    await copyFn(text);
    return { copied: true, errorMessage: null };
  } catch {
    return {
      copied: false,
      errorMessage:
        "Không thể ghi vào clipboard. Bản xem trước vẫn được giữ bên dưới để bạn bôi đen và sao chép thủ công.",
    };
  }
}

export async function browseCliExecutable(
  title: string,
  defaultPath?: string | null,
  platformOs?: "windows" | "macos",
): Promise<string | null> {
  if (!isTauriRuntime()) {
    const picked = window.prompt(title, defaultPath ?? "");
    return picked && picked.trim() ? picked.trim() : null;
  }
  const selected = await openFileDialog({
    title,
    multiple: false,
    directory: false,
    defaultPath: defaultPath ?? undefined,
    ...(platformOs === "macos"
      ? {}
      : {
          filters: [
            {
              name: "CLI Executables",
              extensions: ["exe", "cmd", "bat"],
            },
          ],
        }),
  });
  return typeof selected === "string" && selected.trim() ? selected : null;
}
