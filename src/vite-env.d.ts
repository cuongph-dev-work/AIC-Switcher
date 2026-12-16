/// <reference types="vite/client" />

interface TauriWindowMetadata {
  currentWindow?: {
    label?: string;
  };
}

interface TauriInternals {
  metadata?: TauriWindowMetadata;
}

interface Window {
  __TAURI_INTERNALS__?: TauriInternals;
}

