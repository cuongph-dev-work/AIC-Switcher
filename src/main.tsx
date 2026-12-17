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
import { resolveWindowRole } from "./utils/opsControllers";

const App = lazy(() =>
  import("./App").then((m) => ({ default: m.App })),
);
const TrayPopover = lazy(() =>
  import("./screens/TrayPopover").then((m) => ({ default: m.TrayPopover })),
);

function getWindowRole() {
  const tauri = isTauriRuntime();
  let tauriLabel: unknown = null;
  if (tauri) {
    try {
      tauriLabel = window.__TAURI_INTERNALS__?.metadata?.currentWindow?.label;
    } catch {
      return "unauthorized" as const;
    }
  }
  return resolveWindowRole(tauri, window.location.hash, tauriLabel);
}

const windowRole = getWindowRole();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <Suspense fallback={null}>
      {windowRole === "tray" ? (
        <TrayPopover />
      ) : windowRole === "main" ? (
        <App />
      ) : (
        <main className="screen-root" data-testid="unauthorized-window-page">
          <div className="inline-alert" role="alert">
            <span>Cửa sổ này không được phép.</span>
          </div>
        </main>
      )}
    </Suspense>
  </React.StrictMode>,
);
