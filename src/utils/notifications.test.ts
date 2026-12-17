import { describe, expect, it, vi } from "vitest";
import trayPopoverSource from "../screens/TrayPopover.tsx?raw";
import type { TodayView } from "../types";
import { resolveOpsToastActivation } from "./notifications";

function makeTodayView(alerts: TodayView["alerts"]): TodayView {
  return {
    localDate: "2026-12-17",
    zone: "UTC",
    revision: 1,
    rules: [],
    runs: [],
    upcoming: [],
    slots: [],
    recovery: "idle",
    lastSuccessAt: null,
    recent: [],
    alerts,
    storage: "ok",
  };
}

describe("notifications & toast activation (UI-WIN-05 / Row 4.5)", () => {
  it("opens main without initialTab, navigates to today, and focuses active alert id", async () => {
    const openMain = vi.fn(async () => ({}));
    const onSelectToday = vi.fn();
    const onFocusAlert = vi.fn();
    const fetchedView = makeTodayView([
      {
        id: "alert-live-1",
        kind: "wake_failed",
        accountId: "cdx_1",
        runId: "run-1",
        action: "retry",
      },
    ]);
    const fetchToday = vi.fn(async () => fetchedView);

    const res = await resolveOpsToastActivation({
      alertId: "alert-live-1",
      openMain,
      fetchToday,
      onSelectToday,
      onFocusAlert,
    });

    expect(openMain).toHaveBeenCalledTimes(1);
    expect(openMain).toHaveBeenCalledWith();
    expect(onSelectToday).toHaveBeenCalledTimes(1);
    expect(fetchToday).toHaveBeenCalledTimes(1);
    expect(onFocusAlert).toHaveBeenCalledWith("alert-live-1");
    expect(res).toEqual({ focusedAlertId: "alert-live-1", unauthorized: false });
  });

  it("opens today safely with null focus when alert already expired", async () => {
    const onSelectToday = vi.fn();
    const onFocusAlert = vi.fn();
    const res = await resolveOpsToastActivation({
      alertId: "alert-expired",
      openMain: async () => ({}),
      fetchToday: async () => makeTodayView([]),
      onSelectToday,
      onFocusAlert,
    });

    expect(onSelectToday).toHaveBeenCalledTimes(1);
    expect(onFocusAlert).toHaveBeenCalledWith(null);
    expect(res).toEqual({ focusedAlertId: null, unauthorized: false });
  });

  it("handles ERR_UNAUTHORIZED fail-closed without navigating or throwing", async () => {
    const onSelectToday = vi.fn();
    const onFocusAlert = vi.fn();
    const onUnauthorized = vi.fn();
    const res = await resolveOpsToastActivation({
      alertId: "alert-1",
      openMain: async () => ({}),
      fetchToday: async () => {
        throw { code: "ERR_UNAUTHORIZED", message: "Forbidden" };
      },
      onSelectToday,
      onFocusAlert,
      onUnauthorized,
    });

    expect(onSelectToday).not.toHaveBeenCalled();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(onFocusAlert).toHaveBeenCalledWith(null);
    expect(res).toEqual({ focusedAlertId: null, unauthorized: true });
  });

  it("navigates to today only after fetchToday runs", async () => {
    const order: string[] = [];
    const res = await resolveOpsToastActivation({
      alertId: "alert-order",
      openMain: async () => {
        order.push("openMain");
      },
      fetchToday: async () => {
        order.push("fetchToday");
        return makeTodayView([]);
      },
      onSelectToday: () => order.push("onSelectToday"),
      onFocusAlert: (id) => order.push(`focus:${String(id)}`),
    });

    expect(order).toEqual(["openMain", "fetchToday", "onSelectToday", "focus:null"]);
    expect(res).toEqual({ focusedAlertId: null, unauthorized: false });
  });

  it("keeps TrayPopover isolated from CMD-28..36 and ops event channels", () => {
    const forbidden = [
      "getToday",
      "saveSchedule",
      "runDiagnostics",
      "prepareAssistance",
      "getUsage",
      "getSwitchDetail",
      "clearTelemetry",
      "exportUsage",
      "retryWakeup",
      "ops-changed",
      "ops-toast-activated",
    ];
    for (const token of forbidden) {
      expect(trayPopoverSource).not.toContain(token);
    }
  });
});
