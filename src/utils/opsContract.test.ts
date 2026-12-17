import { describe, expect, it } from "vitest";
import opsContract from "../../src-tauri/tests/fixtures/ops-contract.json";
import type {
  AlertActivation,
  AssistancePreview,
  AssistanceQuery,
  ClearResult,
  ClearTelemetryQuery,
  DiagnosticQuery,
  DiagnosticReport,
  ExportUsageQuery,
  ExportView,
  OpsChangedEvent,
  RetryWakeupQuery,
  ScheduleWriteRequest,
  SwitchDetail,
  SwitchQuery,
  TodayQuery,
  TodayView,
  UsageQuery,
  UsageView,
  WakeupRun,
} from "../types";

describe("ops-contract fixture parity with Rust DTOs", () => {
  it("matches every CMD-28..36 request/response fixture and event schema", () => {
    const getTodayReq: TodayQuery = opsContract.get_today.request as TodayQuery;
    const getTodayRes: TodayView = opsContract.get_today.response as TodayView;
    expect(Object.keys(getTodayReq)).toEqual([]);
    expect(getTodayRes.storage).toBe("ok");

    const saveReq: ScheduleWriteRequest = opsContract.save_schedule
      .request as ScheduleWriteRequest;
    const saveRes: TodayView = opsContract.save_schedule.response as TodayView;
    expect(saveReq.rules[0]?.enabled).toBe(false);
    expect(saveRes.revision).toBe(1);

    const diagReq: DiagnosticQuery = opsContract.run_diagnostics
      .request as DiagnosticQuery;
    const diagRes: DiagnosticReport = opsContract.run_diagnostics
      .response as DiagnosticReport;
    expect(diagReq.accountId).toBeNull();
    expect(diagRes.steps.map((s) => s.key)).toEqual([
      "cli",
      "profile",
      "proxy",
      "models",
      "client",
    ]);

    const askReq: AssistanceQuery = opsContract.prepare_assistance
      .request as AssistanceQuery;
    const askRes: AssistancePreview = opsContract.prepare_assistance
      .response as AssistancePreview;
    expect(askReq.kind).toBe("provider");
    expect(askRes.text).toContain("<API_KEY>");

    const usageReq: UsageQuery = opsContract.get_usage.request as UsageQuery;
    const usageRes: UsageView = opsContract.get_usage.response as UsageView;
    expect(usageReq.offset).toBeNull();
    expect(usageRes.summary.input).toBeNull();

    const switchReq: SwitchQuery = opsContract.get_switch_detail
      .request as SwitchQuery;
    const switchRes: SwitchDetail = opsContract.get_switch_detail
      .response as SwitchDetail;
    expect(switchReq.switchId).toBe(switchRes.event.id);
    expect(switchRes.reason).toBe("serving_only");

    const clearReq: ClearTelemetryQuery = opsContract.clear_telemetry
      .request as ClearTelemetryQuery;
    const clearRes: ClearResult = opsContract.clear_telemetry
      .response as ClearResult;
    expect(clearReq.confirm).toBe(true);
    expect(clearRes.epoch).toBe(1);

    const exportReq: ExportUsageQuery = opsContract.export_usage
      .request as ExportUsageQuery;
    const exportRes: ExportView = opsContract.export_usage.response as ExportView;
    expect("offset" in exportReq).toBe(false);
    expect(exportRes.version).toBe(1);

    const retryReq: RetryWakeupQuery = opsContract.retry_wakeup
      .request as RetryWakeupQuery;
    const retryRes: WakeupRun = opsContract.retry_wakeup.response as WakeupRun;
    expect(retryReq.runId).toBe(retryRes.id);
    expect(retryRes.status).toBe("queued");

    const opsChanged: OpsChangedEvent = opsContract.ops_changed as OpsChangedEvent;
    expect(opsChanged.area).toBe("today");

    const toastActivated: AlertActivation =
      opsContract.ops_toast_activated as AlertActivation;
    expect(toastActivated.alertId).toBe("9f7f3e96-489c-4c9e-b12f-f7184b321a18");
  });
});
