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

export async function browseCliExecutable(
  title: string,
  defaultPath?: string | null,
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
    filters: [
      {
        name: "CLI Executables",
        extensions: ["exe", "cmd", "bat"],
      },
    ],
  });
  return typeof selected === "string" && selected.trim() ? selected : null;
}
