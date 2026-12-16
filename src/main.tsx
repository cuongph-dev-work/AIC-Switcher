import React, { Suspense, lazy } from "react";
import ReactDOM from "react-dom/client";
import "@fontsource/geist/400.css";
import "@fontsource/geist/500.css";
import "@fontsource/geist/600.css";
import "@fontsource/geist/700.css";
import "@fontsource/geist-mono/400.css";
import "@fontsource/geist-mono/500.css";
import "@fontsource/geist-mono/600.css";
import "./styles.css";

import { isTauriRuntime } from "./tauri";

const App = lazy(() =>
  import("./App").then((m) => ({ default: m.App })),
);
const TrayPopover = lazy(() =>
  import("./screens/TrayPopover").then((m) => ({ default: m.TrayPopover })),
);

function isTrayWindow(): boolean {
  if (!isTauriRuntime()) {
    return window.location.hash === "#tray";
  }
  try {
    return window.__TAURI_INTERNALS__?.metadata?.currentWindow?.label === "tray";
  } catch {
    return false;
  }
}

const trayMode = isTrayWindow();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <Suspense fallback={null}>
      {trayMode ? <TrayPopover /> : <App />}
    </Suspense>
  </React.StrictMode>,
);
