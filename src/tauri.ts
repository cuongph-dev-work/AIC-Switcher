import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AlertActivation,
  AntigravityAccount,
  AntigravityManualStatus,
  AppSnapshot,
  AssistancePreview,
  AssistanceQuery,
  CancelLoginRequest,
  ClearResult,
  ClearTelemetryQuery,
  CodexAccount,
  CreateProxyKeyRequest,
  CreateProxyKeyResponse,
  DeleteAccountRequest,
  DeleteOrphanRequest,
  DiagnosticQuery,
  DiagnosticReport,
  EmptyResponse,
  ErrorCode,
  ErrorPayload,
  ExportUsageQuery,
  ExportView,
  FailoverEvent,
  ImportDefaultCodexRequest,
  LoginDoneEvent,
  LoginStartedResponse,
  NavigateTabEvent,
  OpsAlert,
  OpsChangedEvent,
  OrphanAccountDir,
  OrphanScanResponse,
  PrimeNowAcceptedResponse,
  PrimeNowDoneEvent,
  PrimeNowRequest,
  ProxyApiKeyMeta,
  ProxyKeyIdRequest,
  RefreshAccountRequest,
  RefreshAllRequest,
  RenameAccountRequest,
  RenameProxyKeyRequest,
  ReorderCodexRequest,
  RetryWakeupQuery,
  RevealProxyKeyResponse,
  RotateProxyKeyResponse,
  ScheduleRule,
  ScheduleWriteRequest,
  SetFailoverRequest,
  SetPoolEnabledRequest,
  SetProxyKeyEnabledRequest,
  SetWeeklyLockRequest,
  StartAgyLoginRequest,
  StartCodexLoginRequest,
  SwapAntigravityRequest,
  SwapAntigravityResponse,
  SwitchDetail,
  SwitchEvent,
  SwitchQuery,
  TodayView,
  UpdateCliRequest,
  UpdateCliResponse,
  UpdateSettingsRequest,
  UsageQuery,
  UsageStats,
  UsageView,
  WakeupRun,
  WindowControlRequest,
} from "./types";
import { MESSAGES, formatMsg } from "./utils/messages";
import { getMachineLocalDateString } from "./utils/opsFormat";
import { validateScheduleRules, validateUsageRange } from "./utils/opsValidation";
import {
  MAX_PROXY_EXTRA_KEYS,
  validateAccountName,
  validateFailoverPct,
  validateProxyKeyName,
  validateProxyMaxBodyMb,
  validateProxyPort,
  validateWeeklyThreshold,
} from "./utils/validation";

export const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" &&
  "__TAURI_INTERNALS__" in window &&
  window.__TAURI_INTERNALS__ !== undefined;

const VALID_ERROR_CODES = new Set<ErrorCode>([
  "ERR_VALIDATION",
  "ERR_UNAUTHORIZED",
  "ERR_NOT_FOUND",
  "ERR_CONFLICT",
  "ERR_INVALID_STATE",
  "ERR_CLI_MISSING",
  "ERR_CREDENTIAL_STORE",
  "ERR_UPSTREAM",
  "ERR_RATE_LIMITED",
  "ERR_PAYLOAD_TOO_LARGE",
  "ERR_UNSUPPORTED_MEDIA_TYPE",
  "UNSUPPORTED_PLATFORM",
]);

function isValidErrorCode(val: unknown): val is ErrorCode {
  return typeof val === "string" && VALID_ERROR_CODES.has(val as ErrorCode);
}

export function normalizeErrorPayload(err: unknown): ErrorPayload {
  if (err && typeof err === "object") {
    const record = err as Record<string, unknown>;
    if (isValidErrorCode(record.code) && typeof record.message === "string") {
      return {
        code: record.code,
        message: record.message,
        retryAfterSeconds:
          typeof record.retryAfterSeconds === "number"
            ? record.retryAfterSeconds
            : undefined,
      };
    }
    if ("payload" in record && record.payload) {
      return normalizeErrorPayload(record.payload);
    }
    if (err instanceof Error) {
      return normalizeErrorPayload(err.message);
    }
  }
  if (typeof err === "string") {
    const trimmed = err.trim();
    if (trimmed.startsWith("{")) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object") {
          const obj = parsed as Record<string, unknown>;
          if (isValidErrorCode(obj.code) && typeof obj.message === "string") {
            return {
              code: obj.code,
              message: obj.message,
              retryAfterSeconds:
                typeof obj.retryAfterSeconds === "number"
                  ? obj.retryAfterSeconds
                  : undefined,
            };
          }
        }
      } catch {
        // Fall through to plain message
      }
    }
    return {
      code: "ERR_UPSTREAM",
      message: trimmed || "Unknown IPC error",
    };
  }
  return {
    code: "ERR_UPSTREAM",
    message: "Unknown IPC error",
  };
}

export class IpcError extends Error {
  readonly payload: ErrorPayload;

  constructor(payload: ErrorPayload) {
    super(payload.message);
    this.name = "IpcError";
    this.payload = payload;
  }
}

export function extractErrorPayload(err: unknown): ErrorPayload {
  if (err instanceof IpcError) {
    return err.payload;
  }
  return normalizeErrorPayload(err);
}

async function invokeTauri<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await tauriInvoke<T>(command, args);
  } catch (err: unknown) {
    throw new IpcError(normalizeErrorPayload(err));
  }
}

// ---------------------------------------------------------------------------
// Browser Dev Mock Store (tree-shaken out of production builds via import.meta.env.DEV)
// ---------------------------------------------------------------------------

type AppEventMap = {
  "snapshot-changed": AppSnapshot;
  "auto-switched": FailoverEvent;
  "prime-now-done": PrimeNowDoneEvent;
  "codex-login-done": LoginDoneEvent;
  "agy-login-done": LoginDoneEvent;
  "navigate-tab": NavigateTabEvent;
  "ops-changed": OpsChangedEvent;
  "ops-toast-activated": AlertActivation;
};

type EventListeners = {
  [K in keyof AppEventMap]: Set<(payload: AppEventMap[K]) => void>;
};

const tauriApi = {
  // CMD-01
  loadSnapshot: (): Promise<AppSnapshot> => invokeTauri<AppSnapshot>("load_snapshot"),
  // CMD-02
  getSnapshot: (): Promise<AppSnapshot> => invokeTauri<AppSnapshot>("get_snapshot"),
  // CMD-03
  refreshAllQuotas: (req: RefreshAllRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("refresh_all_quotas", { ...req }),
  // CMD-04
  refreshSingleAccount: (req: RefreshAccountRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("refresh_single_account", { ...req }),
  // CMD-05
  importDefaultCodexAccount: (req: ImportDefaultCodexRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("import_default_codex_account", { ...req }),
  // CMD-06
  startCodexLogin: (req: StartCodexLoginRequest): Promise<LoginStartedResponse> =>
    invokeTauri<LoginStartedResponse>("start_codex_login", { ...req }),
  // CMD-07
  cancelCodexLogin: (req: CancelLoginRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("cancel_codex_login", { ...req }),
  // CMD-08
  reorderCodexQueue: (req: ReorderCodexRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("reorder_codex_queue", { ...req }),
  // CMD-09
  setCodexPoolEnabled: (req: SetPoolEnabledRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("set_codex_pool_enabled", { ...req }),
  // CMD-10
  setCodexWeeklyLock: (req: SetWeeklyLockRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("set_codex_weekly_lock", { ...req }),
  // CMD-11
  primeCodexNow: (req: PrimeNowRequest): Promise<PrimeNowAcceptedResponse> =>
    invokeTauri<PrimeNowAcceptedResponse>("prime_codex_now", { ...req }),
  // CMD-12
  renameAccount: (req: RenameAccountRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("rename_account", { ...req }),
  // CMD-13
  deleteAccount: (req: DeleteAccountRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("delete_account", { ...req }),
  // CMD-14
  startCodexProxy: (): Promise<AppSnapshot> => invokeTauri<AppSnapshot>("start_codex_proxy"),
  // CMD-15
  stopCodexProxy: (): Promise<AppSnapshot> => invokeTauri<AppSnapshot>("stop_codex_proxy"),
  // CMD-16
  setProxyFailoverThreshold: (req: SetFailoverRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("set_proxy_failover_threshold", { ...req }),
  // CMD-17
  revealProxyApiKey: (): Promise<RevealProxyKeyResponse> =>
    invokeTauri<RevealProxyKeyResponse>("reveal_proxy_api_key"),
  // CMD-18
  rotateProxyApiKey: (): Promise<RotateProxyKeyResponse> =>
    invokeTauri<RotateProxyKeyResponse>("rotate_proxy_api_key"),
  // CMD-19
  swapAntigravityAccount: (
    req: SwapAntigravityRequest,
  ): Promise<SwapAntigravityResponse> =>
    invokeTauri<SwapAntigravityResponse>("swap_antigravity_account", { ...req }),
  // CMD-20
  startAntigravityLogin: (req: StartAgyLoginRequest): Promise<LoginStartedResponse> =>
    invokeTauri<LoginStartedResponse>("start_antigravity_login", { ...req }),
  // CMD-21
  cancelAntigravityLogin: (req: CancelLoginRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("cancel_antigravity_login", { ...req }),
  getAntigravityLoginStatus: (): Promise<AntigravityManualStatus> =>
    invokeTauri<AntigravityManualStatus>("get_antigravity_login_status"),
  // CMD-22
  detectCliSetups: (): Promise<AppSnapshot> => invokeTauri<AppSnapshot>("detect_cli_setups"),
  // CMD-23
  updateAppSettings: (req: UpdateSettingsRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("update_app_settings", { ...req }),
  // CMD-24
  scanOrphanProfileDirs: (): Promise<OrphanScanResponse> =>
    invokeTauri<OrphanScanResponse>("scan_orphan_profile_dirs"),
  // CMD-25
  deleteOrphanProfileDir: (req: DeleteOrphanRequest): Promise<OrphanScanResponse> =>
    invokeTauri<OrphanScanResponse>("delete_orphan_profile_dir", { ...req }),
  // CMD-26
  windowControl: (req: WindowControlRequest): Promise<EmptyResponse> =>
    invokeTauri<EmptyResponse>("window_control", { ...req }),
  // CMD-27
  updateCliTool: (req: UpdateCliRequest): Promise<UpdateCliResponse> =>
    invokeTauri<UpdateCliResponse>("update_cli_tool", { ...req }),
  // CMD-28
  getToday: (): Promise<TodayView> => invokeTauri<TodayView>("get_today", {}),
  // CMD-29
  saveSchedule: (req: ScheduleWriteRequest): Promise<TodayView> =>
    invokeTauri<TodayView>("save_schedule", {
      expectedRevision: req.expectedRevision,
      rules: req.rules.map((r) => ({
        id: r.id,
        accountId: r.accountId,
        enabled: r.enabled,
        days: [...r.days],
        time: r.time.trim(),
      })),
    }),
  // CMD-30
  runDiagnostics: (req: DiagnosticQuery = {}): Promise<DiagnosticReport> =>
    invokeTauri<DiagnosticReport>("run_diagnostics", {
      accountId: req.accountId ?? null,
    }),
  // CMD-31
  prepareAssistance: (req: AssistanceQuery): Promise<AssistancePreview> =>
    invokeTauri<AssistancePreview>("prepare_assistance", {
      kind: req.kind,
      accountId: req.accountId ?? null,
    }),
  // CMD-32
  getUsage: (req: UsageQuery): Promise<UsageView> =>
    invokeTauri<UsageView>("get_usage", {
      from: req.from,
      to: req.to,
      accountId: req.accountId ?? null,
      model: req.model ?? null,
      offset: req.offset ?? null,
    }),
  // CMD-33
  getSwitchDetail: (req: SwitchQuery): Promise<SwitchDetail> =>
    invokeTauri<SwitchDetail>("get_switch_detail", {
      switchId: req.switchId,
    }),
  // CMD-34
  clearTelemetry: (req: ClearTelemetryQuery): Promise<ClearResult> =>
    invokeTauri<ClearResult>("clear_telemetry", {
      confirm: req.confirm,
    }),
  // CMD-35
  exportUsage: (req: ExportUsageQuery): Promise<ExportView> =>
    invokeTauri<ExportView>("export_usage", {
      from: req.from,
      to: req.to,
      accountId: req.accountId ?? null,
      model: req.model ?? null,
    }),
  // CMD-36
  retryWakeup: (req: RetryWakeupQuery): Promise<WakeupRun> =>
    invokeTauri<WakeupRun>("retry_wakeup", {
      runId: req.runId,
    }),
  // CMD-37
  createProxyApiKey: (req: CreateProxyKeyRequest): Promise<CreateProxyKeyResponse> =>
    invokeTauri<CreateProxyKeyResponse>("create_proxy_api_key", {
      name: req.name,
    }),
  // CMD-38
  revealProxyExtraKey: (req: ProxyKeyIdRequest): Promise<RevealProxyKeyResponse> =>
    invokeTauri<RevealProxyKeyResponse>("reveal_proxy_extra_key", {
      keyId: req.keyId,
    }),
  // CMD-39
  setProxyKeyEnabled: (req: SetProxyKeyEnabledRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("set_proxy_extra_key_enabled", {
      keyId: req.keyId,
      enabled: req.enabled,
    }),
  // CMD-40
  renameProxyExtraKey: (req: RenameProxyKeyRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("rename_proxy_extra_key", {
      keyId: req.keyId,
      name: req.name,
    }),
  // CMD-41
  deleteProxyExtraKey: (req: ProxyKeyIdRequest): Promise<AppSnapshot> =>
    invokeTauri<AppSnapshot>("delete_proxy_extra_key", {
      keyId: req.keyId,
    }),
};

type ApiClient = typeof tauriApi;
type ListenEventFn = <K extends keyof AppEventMap>(
  eventName: K,
  handler: (payload: AppEventMap[K]) => void,
) => Promise<UnlistenFn>;

function createBrowserDevMock(): { api: ApiClient; listenEvent: ListenEventFn } {
  const mockListeners: EventListeners = {
    "snapshot-changed": new Set(),
    "auto-switched": new Set(),
    "prime-now-done": new Set(),
    "codex-login-done": new Set(),
    "agy-login-done": new Set(),
    "navigate-tab": new Set(),
    "ops-changed": new Set(),
    "ops-toast-activated": new Set(),
  };

  function emitMock<K extends keyof AppEventMap>(eventName: K, payload: AppEventMap[K]): void {
    for (const listener of mockListeners[eventName]) {
      listener(payload);
    }
  }

  function computeMockEnabledPoolCount(accounts: CodexAccount[]): number {
    return accounts.filter(
      (a) =>
        a.poolEnabled &&
        a.state !== "needs-login" &&
        !(a.weeklyLock?.enabled && a.weeklyLock.locked),
    ).length;
  }

  const MOCK_PROXY_KEY_ID_RE = /^pkey_[0-9a-f]{8}$/;
  const MOCK_SECRET_ALNUM =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

  function assertMockProxyKeyId(keyId: string): void {
    if (!MOCK_PROXY_KEY_ID_RE.test(keyId)) {
      throwMockErr("ERR_VALIDATION", MESSAGES.MSG20);
    }
  }

  function generateMockProxySecret(): string {
    let body = "";
    for (let idx = 0; idx < 32; idx += 1) {
      body += MOCK_SECRET_ALNUM[Math.floor(Math.random() * MOCK_SECRET_ALNUM.length)];
    }
    return `aisw_${body}`;
  }

  let mockProxySecret = "aisw_demo0000000000000000000000007f3a";
  const mockExtraKeySecrets = new Map<string, string>();
  let mockOrphans: OrphanAccountDir[] = [
    {
      toolId: "codex",
      id: "cdx_old99a1",
      path: "C:\\Users\\dev\\AppData\\Local\\hoangphan\\AI Account Switcher\\accounts\\codex\\cdx_old99a1",
      sizeBytes: 12_582_912,
      sizeLabel: "12.0 MB",
      inUse: false,
    },
  ];

  function deriveMockSnapshot(raw: AppSnapshot): AppSnapshot {
    const sortedCodex = [...raw.codexAccounts]
      .sort((a, b) => a.order - b.order)
      .map((acc, idx) => ({ ...acc, order: idx + 1 }));

    const running = raw.proxyStatus.state === "running";
    let servingId = running ? raw.proxyStatus.servingAccountId : null;
    const isSlotEligible = (acc: CodexAccount): boolean =>
      acc.poolEnabled &&
      acc.state !== "needs-login" &&
      !(acc.weeklyLock?.enabled && acc.weeklyLock.locked) &&
      acc.runtimeState !== "coolingDown" &&
      acc.runtimeState !== "errored" &&
      (acc.quota?.fiveHour.remainingPct ?? 100) > raw.proxyConfig.failoverRemainingPct &&
      (acc.quota?.weekly.remainingPct ?? 100) > 0;

    if (running) {
      const current = sortedCodex.find((a) => a.id === servingId);
      if (!current || !isSlotEligible(current)) {
        servingId = sortedCodex.find(isSlotEligible)?.id ?? null;
      }
    }

    const codexAccounts = sortedCodex.map((acc) => {
      let state = acc.state;
      if (state !== "needs-login" && state !== "exhausted") {
        state = running && acc.id === servingId ? "active" : "idle";
      }
      return { ...acc, state };
    });

    const servingAcc = codexAccounts.find((a) => a.id === servingId) ?? null;

    const antigravityAccounts: AntigravityAccount[] = raw.antigravityAccounts.map((acc) => ({
      ...acc,
      state:
        acc.state === "needs-login"
          ? "needs-login"
          : raw.activeAntigravityAccountId === acc.id
            ? "active"
            : "idle",
    }));

    const allowLan = Boolean(raw.proxyConfig.allowLan);
    const port = raw.proxyConfig.port;

    return {
      ...raw,
      codexAccounts,
      antigravityAccounts,
      enabledPoolCount: computeMockEnabledPoolCount(codexAccounts),
      totalCodexCount: codexAccounts.length,
      proxyConfig: {
        ...raw.proxyConfig,
        allowLan,
        bindHost: allowLan ? "0.0.0.0" : "127.0.0.1",
        extraKeys: [...raw.proxyConfig.extraKeys],
      },
      proxyStatus: {
        ...raw.proxyStatus,
        baseUrl: `http://127.0.0.1:${port}/v1`,
        lanBaseUrls: allowLan ? [`http://192.168.1.24:${port}/v1`] : [],
        servingAccountId: servingId,
        servingAccountName: servingAcc?.name ?? null,
      },
      orphanSummary: {
        count: mockOrphans.length,
        totalSizeBytes: mockOrphans.reduce((acc, item) => acc + item.sizeBytes, 0),
        totalSizeLabel:
          mockOrphans.length === 0
            ? "0 B"
            : `${(mockOrphans.reduce((acc, item) => acc + item.sizeBytes, 0) / 1_048_576).toFixed(1)} MB`,
      },
    };
  }

  let mockState: AppSnapshot = {
    codexAccounts: [
      {
        id: "default-codex",
        name: "Machine Default",
        email: "cuong.default@company.vn",
        plan: "Plus",
        isDefault: true,
        order: 1,
        state: "active",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: { enabled: true, remainingThreshold: 20, locked: false },
        quota: {
          fiveHour: {
            label: "5-hour left",
            remainingPct: 68.4,
            resetAt: new Date(Date.now() + 2 * 3600_000 + 25 * 60_000).toISOString(),
          },
          weekly: {
            label: "Weekly left",
            remainingPct: 54.0,
            resetAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
          },
          antigravityBuckets: null,
          plan: "Plus",
          resetCreditsAvailable: null,
          primeAvailable: false,
          rateLimitedUntil: null,
          updatedAt: new Date(Date.now() - 120_000).toISOString(),
          error: null,
        },
        lastUsedAt: new Date(Date.now() - 45_000).toISOString(),
      },
      {
        id: "cdx_a1b2c3d4",
        name: "Codex Work",
        email: "work.pool@company.vn",
        plan: "Pro",
        isDefault: false,
        order: 2,
        state: "idle",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: { enabled: true, remainingThreshold: 25, locked: false },
        quota: {
          fiveHour: {
            label: "5-hour left",
            remainingPct: 100.0,
            resetAt: null,
          },
          weekly: {
            label: "Weekly left",
            remainingPct: 82.5,
            resetAt: new Date(Date.now() + 5 * 86_400_000).toISOString(),
          },
          antigravityBuckets: null,
          plan: "Pro",
          resetCreditsAvailable: 2,
          primeAvailable: true,
          rateLimitedUntil: null,
          updatedAt: new Date(Date.now() - 180_000).toISOString(),
          error: null,
        },
        lastUsedAt: new Date(Date.now() - 3600_000).toISOString(),
      },
      {
        id: "cdx_e5f60718",
        name: "Reserve Slot",
        email: "reserve.slot@company.vn",
        plan: "Plus",
        isDefault: false,
        order: 3,
        state: "idle",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: false,
        weeklyLock: null,
        quota: {
          fiveHour: {
            label: "5-hour left",
            remainingPct: 16.0,
            resetAt: new Date(Date.now() + 45 * 60_000).toISOString(),
          },
          weekly: {
            label: "Weekly left",
            remainingPct: 18.0,
            resetAt: new Date(Date.now() + 3 * 86_400_000).toISOString(),
          },
          antigravityBuckets: null,
          plan: "Plus",
          resetCreditsAvailable: 0,
          primeAvailable: false,
          rateLimitedUntil: null,
          updatedAt: new Date(Date.now() - 600_000).toISOString(),
          error: null,
        },
        lastUsedAt: null,
      },
    ],
    antigravityAccounts: [
      {
        id: "agy_8f12a03c",
        email: "alex.chen@gmail.com",
        name: "Alex Chen",
        initials: "AC",
        plan: "Pro",
        state: "active",
        quota: {
          fiveHour: {
            label: "5-hour left",
            remainingPct: 74.0,
            resetAt: new Date(Date.now() + 3 * 3600_000).toISOString(),
          },
          weekly: {
            label: "Weekly left",
            remainingPct: 62.0,
            resetAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
          },
          antigravityBuckets: [
            {
              group: "gemini",
              title: "Gemini models",
              subtitle: "Gemini 2.5 Pro · Gemini 2.5 Flash",
              fiveHour: {
                label: "5-hour left",
                remainingPct: 88.0,
                resetAt: new Date(Date.now() + 3 * 3600_000).toISOString(),
              },
              weekly: {
                label: "Weekly left",
                remainingPct: 79.0,
                resetAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
              },
            },
            {
              group: "claude_gpt",
              title: "Claude & GPT",
              subtitle: "Claude Sonnet 4 · GPT-5",
              fiveHour: {
                label: "5-hour left",
                remainingPct: 74.0,
                resetAt: new Date(Date.now() + 3 * 3600_000).toISOString(),
              },
              weekly: {
                label: "Weekly left",
                remainingPct: 62.0,
                resetAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
              },
            },
          ],
          plan: "Pro",
          resetCreditsAvailable: null,
          primeAvailable: null,
          rateLimitedUntil: null,
          updatedAt: new Date(Date.now() - 90_000).toISOString(),
          error: null,
        },
        lastUsedAt: new Date(Date.now() - 90_000).toISOString(),
      },
      {
        id: "agy_4b9e1102",
        email: "work.dev@company.com",
        name: "work.dev@company.com",
        initials: "WO",
        plan: "Pro",
        state: "idle",
        quota: {
          fiveHour: {
            label: "5-hour left",
            remainingPct: 19.0,
            resetAt: new Date(Date.now() + 1 * 3600_000).toISOString(),
          },
          weekly: {
            label: "Weekly left",
            remainingPct: 48.0,
            resetAt: new Date(Date.now() + 6 * 86_400_000).toISOString(),
          },
          antigravityBuckets: [
            {
              group: "gemini",
              title: "Gemini models",
              subtitle: "Gemini 2.5 Pro · Gemini 2.5 Flash",
              fiveHour: {
                label: "5-hour left",
                remainingPct: 19.0,
                resetAt: new Date(Date.now() + 1 * 3600_000).toISOString(),
              },
              weekly: {
                label: "Weekly left",
                remainingPct: 48.0,
                resetAt: new Date(Date.now() + 6 * 86_400_000).toISOString(),
              },
            },
            {
              group: "claude_gpt",
              title: "Claude & GPT",
              subtitle: "Claude Sonnet 4 · GPT-5",
              fiveHour: {
                label: "5-hour left",
                remainingPct: 92.0,
                resetAt: new Date(Date.now() + 4 * 3600_000).toISOString(),
              },
              weekly: {
                label: "Weekly left",
                remainingPct: 84.0,
                resetAt: new Date(Date.now() + 6 * 86_400_000).toISOString(),
              },
            },
          ],
          plan: "Pro",
          resetCreditsAvailable: null,
          primeAvailable: null,
          rateLimitedUntil: null,
          updatedAt: new Date(Date.now() - 86_400_000).toISOString(),
          error: null,
        },
        lastUsedAt: new Date(Date.now() - 86_400_000).toISOString(),
      },
    ],
    activeAntigravityAccountId: "agy_8f12a03c",
    enabledPoolCount: 2,
    totalCodexCount: 3,
    proxyConfig: {
      bindHost: "127.0.0.1",
      allowLan: false,
      port: 8783,
      maxBodyBytes: 67_108_864,
      failoverRemainingPct: 5,
      keyPrefix: "aisw_",
      keyLast4: "7f3a",
      extraKeys: [],
    },
    proxyStatus: {
      state: "running",
      baseUrl: "http://127.0.0.1:8783/v1",
      lanBaseUrls: [],
      servingAccountId: "default-codex",
      servingAccountName: "Machine Default",
      error: null,
    },
    settings: {
      autoStartProxy: true,
      autoRefreshCodexOauth: true,
      launchOnStartup: false,
      minimizeToTrayOnClose: true,
    },
    toolSetups: {
      codex: {
        toolId: "codex",
        binaryPath: "C:\\Users\\dev\\AppData\\Roaming\\fnm\\aliases\\default\\codex.cmd",
        defaultConfigDir: "C:\\Users\\dev\\.codex",
        detected: true,
        version: "codex-cli 0.175.0",
        source: "default",
        latestVersion: "0.178.0",
        updateAvailable: true,
        versionCheckedAt: new Date(Date.now() - 300_000).toISOString(),
      },
      antigravity: {
        toolId: "antigravity",
        binaryPath: "C:\\Users\\dev\\AppData\\Local\\agy\\bin\\agy.EXE",
        defaultConfigDir: null,
        detected: true,
        version: "1.5.30",
        source: "default",
        latestVersion: null,
        updateAvailable: false,
        versionCheckedAt: null,
      },
    },
    orphanSummary: {
      count: 1,
      totalSizeBytes: 12_582_912,
      totalSizeLabel: "12.0 MB",
    },
    warnings: [],
    platformCapabilities: {
      os: "windows",
      arch: "x64",
      supportsCodex: true,
      supportsAgyLogin: true,
      supportsAgySwitch: true,
      supportsLaunchAtLogin: true,
      supportsNotifications: true,
      supportsCliUpdate: { codex: true, agy: true },
      usesNativeWindowControls: false,
    },
  };

  function commitMock(next: AppSnapshot): AppSnapshot {
    mockState = deriveMockSnapshot(next);
    emitMock("snapshot-changed", mockState);
    return mockState;
  }

  function throwMockErr(code: ErrorCode, message: string): never {
    throw new IpcError({ code, message });
  }

  let mockLoginTimer: number | null = null;
  let mockOpsRevision = 1;
  let mockCleared = false;
  let mockClearEpoch = 1;
  let mockLastDiagnosticAt: string | null = null;
  let mockLastDiagnosticAccountId: string | null = null;
  let mockOpsRules: ScheduleRule[] = [
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000001",
      accountId: "cdx_a1b2c3d4",
      enabled: true,
      days: [1, 2, 3, 4, 5],
      time: "08:30",
    },
  ];
  const mockOpsRuns: WakeupRun[] = [
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000010",
      ruleId: "8c2f4f0e-4d5a-4b11-9b34-000000000001",
      accountId: "cdx_a1b2c3d4",
      dueAt: new Date(Date.now() - 2 * 3600_000).toISOString(),
      status: "confirmed",
      reason: null,
      retryable: false,
      sentAt: new Date(Date.now() - 2 * 3600_000).toISOString(),
      finishedAt: new Date(Date.now() - 2 * 3600_000 + 2500).toISOString(),
    },
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000011",
      ruleId: "8c2f4f0e-4d5a-4b11-9b34-000000000001",
      accountId: "cdx_a1b2c3d4",
      dueAt: new Date(Date.now() - 120_000).toISOString(),
      status: "failed",
      reason: "preflight",
      retryable: true,
      sentAt: null,
      finishedAt: new Date(Date.now() - 115_000).toISOString(),
    },
  ];
  const mockSwitches: SwitchEvent[] = [
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000021",
      at: new Date(Date.now() - 18 * 60_000).toISOString(),
      kind: "session",
      fromSlot: "default-codex",
      toSlot: "cdx_a1b2c3d4",
      reason: "quota_threshold",
      model: "gpt-5.3-codex",
      beforeId: "req-before-1",
      afterId: "req-after-1",
    },
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000022",
      at: new Date(Date.now() - 55 * 60_000).toISOString(),
      kind: "serving",
      fromSlot: "cdx_a1b2c3d4",
      toSlot: "default-codex",
      reason: "rate_limit_429",
      model: null,
      beforeId: null,
      afterId: null,
    },
  ];
  const mockOpsAlerts: OpsAlert[] = [
    {
      id: "8c2f4f0e-4d5a-4b11-9b34-000000000031",
      kind: "wake_failed",
      accountId: "cdx_a1b2c3d4",
      runId: "8c2f4f0e-4d5a-4b11-9b34-000000000011",
      action: "retry",
    },
  ];

  function buildMockUsageMetrics(
    fromIso: string,
    toIso: string,
    accountId: string | null,
    model: string | null,
  ) {
    const emptyCheck =
      (accountId && accountId !== "default-codex" && accountId !== "cdx_a1b2c3d4") ||
      (model && model !== "gpt-5.3-codex");
    const sampleStats: UsageStats = emptyCheck
      ? {
          requests: 0,
          successes: 0,
          errors: 0,
          cancelled: 0,
          attempts: 0,
          retries: 0,
          failovers: 0,
          input: null,
          output: null,
          cached: null,
          uncached: null,
          hitPct: null,
          missPct: null,
          requestsWithHitPct: null,
          p50Input: null,
          p95Input: null,
          p50TtftMs: null,
          p95DurationMs: null,
          coverage: {
            inputN: 0,
            outputN: 0,
            pairedN: 0,
            hitRequestDenom: 0,
            promptN: 0,
            ttftN: 0,
            durationN: 0,
          },
        }
      : {
          requests: 2,
          successes: 2,
          errors: 0,
          cancelled: 0,
          attempts: 2,
          retries: 0,
          failovers: 1,
          input: 110,
          output: 40,
          cached: 90,
          uncached: 20,
          hitPct: (90 / 110) * 100,
          missPct: (20 / 110) * 100,
          requestsWithHitPct: 50,
          p50Input: 10,
          p95Input: 100,
          p50TtftMs: 240,
          p95DurationMs: 1450,
          coverage: {
            inputN: 2,
            outputN: 2,
            pairedN: 2,
            hitRequestDenom: 2,
            promptN: 2,
            ttftN: 2,
            durationN: 2,
          },
        };
    return {
      summary: sampleStats,
      buckets: emptyCheck ? [] : [{ start: fromIso, end: toIso, stats: sampleStats }],
      bySlot: emptyCheck
        ? []
        : [
            { key: "default-codex", stats: sampleStats },
            { key: "cdx_a1b2c3d4", stats: sampleStats },
          ],
      byModel: emptyCheck ? [] : [{ key: "gpt-5.3-codex", stats: sampleStats }],
    };
  }

  const mockApi: ApiClient = {
    async loadSnapshot(): Promise<AppSnapshot> {
      mockState = deriveMockSnapshot(mockState);
      return mockState;
    },

    async getSnapshot(): Promise<AppSnapshot> {
      mockState = deriveMockSnapshot(mockState);
      return mockState;
    },

    async refreshAllQuotas(req: RefreshAllRequest): Promise<AppSnapshot> {
      const now = new Date().toISOString();
      const nextCodex =
        req.toolId === null || req.toolId === "codex"
          ? mockState.codexAccounts.map((acc) => ({
              ...acc,
              quota: acc.quota ? { ...acc.quota, updatedAt: now, error: null } : acc.quota,
            }))
          : mockState.codexAccounts;
      const nextAgy =
        req.toolId === null || req.toolId === "antigravity"
          ? mockState.antigravityAccounts.map((acc) => ({
              ...acc,
              quota: acc.quota ? { ...acc.quota, updatedAt: now, error: null } : acc.quota,
            }))
          : mockState.antigravityAccounts;
      return commitMock({
        ...mockState,
        codexAccounts: nextCodex,
        antigravityAccounts: nextAgy,
      });
    },

    async refreshSingleAccount(req: RefreshAccountRequest): Promise<AppSnapshot> {
      const now = new Date().toISOString();
      if (req.toolId === "codex") {
        if (!mockState.codexAccounts.some((a) => a.id === req.accountId)) {
          throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
        }
        return commitMock({
          ...mockState,
          codexAccounts: mockState.codexAccounts.map((a) =>
            a.id === req.accountId && a.quota
              ? { ...a, quota: { ...a.quota, updatedAt: now, error: null } }
              : a,
          ),
        });
      }
      if (req.accountId !== mockState.activeAntigravityAccountId) {
        throwMockErr(
          "ERR_INVALID_STATE",
          "Chỉ có thể làm mới tài khoản Antigravity đang active trong agy CLI.",
        );
      }
      return commitMock({
        ...mockState,
        antigravityAccounts: mockState.antigravityAccounts.map((a) =>
          a.id === req.accountId && a.quota
            ? { ...a, quota: { ...a.quota, updatedAt: now, error: null } }
            : a,
        ),
      });
    },

    async importDefaultCodexAccount(req: ImportDefaultCodexRequest): Promise<AppSnapshot> {
      const check = validateAccountName(req.name);
      if (!check.ok) throwMockErr("ERR_VALIDATION", check.message);
      if (mockState.codexAccounts.some((a) => a.isDefault)) {
        throwMockErr("ERR_CONFLICT", MESSAGES.MSG25);
      }
      const newAcc: CodexAccount = {
        id: "default-codex",
        name: check.value,
        email: "default.mock@company.vn",
        plan: "Plus",
        isDefault: true,
        order: mockState.codexAccounts.length + 1,
        state: "idle",
        runtimeState: "available",
        cooldownUntil: null,
        poolEnabled: true,
        weeklyLock: null,
        quota: {
          fiveHour: { label: "5-hour left", remainingPct: 92, resetAt: null },
          weekly: { label: "Weekly left", remainingPct: 88, resetAt: null },
          antigravityBuckets: null,
          plan: "Plus",
          resetCreditsAvailable: null,
          primeAvailable: true,
          rateLimitedUntil: null,
          updatedAt: new Date().toISOString(),
          error: null,
        },
        lastUsedAt: null,
      };
      return commitMock({
        ...mockState,
        codexAccounts: [...mockState.codexAccounts, newAcc],
      });
    },

    async startCodexLogin(req: StartCodexLoginRequest): Promise<LoginStartedResponse> {
      if (req.mode === "new_profile") {
        const check = validateAccountName(req.name ?? "");
        if (!check.ok) throwMockErr("ERR_VALIDATION", check.message);
      }
      const pendingId = `login_${Date.now()}`;
      mockLoginTimer = window.setTimeout(() => {
        if (req.mode === "new_profile") {
          const id = `cdx_${Math.random().toString(16).slice(2, 10)}`;
          const created: CodexAccount = {
            id,
            name: (req.name ?? "Codex Account").trim(),
            email: "new.profile@company.vn",
            plan: "Plus",
            isDefault: false,
            order: mockState.codexAccounts.length + 1,
            state: "idle",
            runtimeState: "available",
            cooldownUntil: null,
            poolEnabled: true,
            weeklyLock: null,
            quota: {
              fiveHour: { label: "5-hour left", remainingPct: 100, resetAt: null },
              weekly: { label: "Weekly left", remainingPct: 100, resetAt: null },
              antigravityBuckets: null,
              plan: "Plus",
              resetCreditsAvailable: 0,
              primeAvailable: true,
              rateLimitedUntil: null,
              updatedAt: new Date().toISOString(),
              error: null,
            },
            lastUsedAt: null,
          };
          commitMock({
            ...mockState,
            codexAccounts: [...mockState.codexAccounts, created],
          });
          emitMock("codex-login-done", {
            pendingId,
            toolId: "codex",
            status: "success",
            accountId: id,
            previousAccountId: null,
            errorCode: null,
            message: "Login completed",
          });
        } else {
          commitMock({
            ...mockState,
            codexAccounts: mockState.codexAccounts.map((a) =>
              a.id === req.accountId ? { ...a, state: "idle" } : a,
            ),
          });
          emitMock("codex-login-done", {
            pendingId,
            toolId: "codex",
            status: "success",
            accountId: req.accountId ?? null,
            previousAccountId: null,
            errorCode: null,
            message: "Re-login completed",
          });
        }
      }, 900);
      return { pendingId, previousAccountId: null };
    },

    async cancelCodexLogin(req: CancelLoginRequest): Promise<AppSnapshot> {
      if (mockLoginTimer !== null) {
        window.clearTimeout(mockLoginTimer);
        mockLoginTimer = null;
      }
      emitMock("codex-login-done", {
        pendingId: req.pendingId,
        toolId: "codex",
        status: "cancelled",
        accountId: null,
        previousAccountId: null,
        errorCode: null,
        message: "Login cancelled",
      });
      return mockState;
    },

    async reorderCodexQueue(req: ReorderCodexRequest): Promise<AppSnapshot> {
      const prevServing = mockState.proxyStatus.servingAccountId;
      const prevServingName = mockState.proxyStatus.servingAccountName;
      const reordered: CodexAccount[] = [];
      req.orderedAccountIds.forEach((id, idx) => {
        const found = mockState.codexAccounts.find((a) => a.id === id);
        if (found) {
          reordered.push({ ...found, order: idx + 1 });
        }
      });
      const next = commitMock({ ...mockState, codexAccounts: reordered });
      if (
        prevServing &&
        next.proxyStatus.state === "running" &&
        next.proxyStatus.servingAccountId !== prevServing
      ) {
        emitMock("auto-switched", {
          fromAccountId: prevServing,
          fromAccountName: prevServingName ?? prevServing,
          toAccountId: next.proxyStatus.servingAccountId,
          toAccountName: next.proxyStatus.servingAccountName,
          reason: "queue_reordered",
          timestamp: new Date().toISOString(),
        });
      }
      return next;
    },

    async setCodexPoolEnabled(req: SetPoolEnabledRequest): Promise<AppSnapshot> {
      const target = mockState.codexAccounts.find((a) => a.id === req.accountId);
      if (!target) throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      if (
        req.enabled &&
        (target.state === "needs-login" ||
          (target.weeklyLock?.enabled && target.weeklyLock.locked))
      ) {
        throwMockErr("ERR_INVALID_STATE", MESSAGES.MSG04);
      }
      return commitMock({
        ...mockState,
        codexAccounts: mockState.codexAccounts.map((a) =>
          a.id === req.accountId ? { ...a, poolEnabled: req.enabled } : a,
        ),
      });
    },

    async setCodexWeeklyLock(req: SetWeeklyLockRequest): Promise<AppSnapshot> {
      const chk = validateWeeklyThreshold(req.remainingThreshold);
      if (!chk.ok) throwMockErr("ERR_VALIDATION", chk.message);
      return commitMock({
        ...mockState,
        codexAccounts: mockState.codexAccounts.map((a) => {
          if (a.id !== req.accountId) return a;
          const wPct = a.quota?.weekly.remainingPct;
          const locked = !req.enabled
            ? false
            : wPct != null && !a.quota?.error
              ? wPct <= chk.value
              : Boolean(a.weeklyLock?.locked);
          return {
            ...a,
            weeklyLock: {
              enabled: req.enabled,
              remainingThreshold: chk.value,
              locked,
            },
          };
        }),
      });
    },

    async primeCodexNow(req: PrimeNowRequest): Promise<PrimeNowAcceptedResponse> {
      const acc = mockState.codexAccounts.find((a) => a.id === req.accountId);
      if (!acc) throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      if (
        acc.state === "needs-login" ||
        (acc.weeklyLock?.enabled && acc.weeklyLock.locked) ||
        mockState.proxyStatus.servingAccountId === acc.id
      ) {
        throwMockErr(
          "ERR_INVALID_STATE",
          "Tài khoản hiện không đủ điều kiện Prime now.",
        );
      }
      window.setTimeout(() => {
        commitMock({
          ...mockState,
          codexAccounts: mockState.codexAccounts.map((a) =>
            a.id === acc.id && a.quota
              ? {
                  ...a,
                  quota: {
                    ...a.quota,
                    primeAvailable: false,
                    fiveHour: {
                      ...a.quota.fiveHour,
                      resetAt: new Date(Date.now() + 5 * 3600_000).toISOString(),
                    },
                  },
                }
              : a,
          ),
        });
        emitMock("prime-now-done", {
          accountId: acc.id,
          accountName: acc.name,
          kind: "success",
          message: formatMsg("MSG08", { accountName: acc.name }),
        });
      }, 800);
      return {
        kind: "pending",
        message: `Đang mở cửa sổ 5 giờ cho ${acc.name}...`,
      };
    },

    async renameAccount(req: RenameAccountRequest): Promise<AppSnapshot> {
      const chk = validateAccountName(req.name);
      if (!chk.ok) throwMockErr("ERR_VALIDATION", chk.message);
      if (req.toolId === "codex") {
        return commitMock({
          ...mockState,
          codexAccounts: mockState.codexAccounts.map((a) =>
            a.id === req.accountId ? { ...a, name: chk.value } : a,
          ),
        });
      }
      const initials =
        chk.value
          .replace(/[^a-zA-Z0-9]/g, "")
          .slice(0, 2)
          .toUpperCase() || "AG";
      return commitMock({
        ...mockState,
        antigravityAccounts: mockState.antigravityAccounts.map((a) =>
          a.id === req.accountId ? { ...a, name: chk.value, initials } : a,
        ),
      });
    },

    async deleteAccount(req: DeleteAccountRequest): Promise<AppSnapshot> {
      if (req.toolId === "codex") {
        return commitMock({
          ...mockState,
          codexAccounts: mockState.codexAccounts.filter((a) => a.id !== req.accountId),
        });
      }
      return commitMock({
        ...mockState,
        antigravityAccounts: mockState.antigravityAccounts.filter(
          (a) => a.id !== req.accountId,
        ),
        activeAntigravityAccountId:
          mockState.activeAntigravityAccountId === req.accountId
            ? null
            : mockState.activeAntigravityAccountId,
      });
    },

    async startCodexProxy(): Promise<AppSnapshot> {
      return commitMock({
        ...mockState,
        proxyStatus: { ...mockState.proxyStatus, state: "running", error: null },
      });
    },

    async stopCodexProxy(): Promise<AppSnapshot> {
      return commitMock({
        ...mockState,
        proxyStatus: {
          ...mockState.proxyStatus,
          state: "stopped",
          servingAccountId: null,
          servingAccountName: null,
        },
      });
    },

    async setProxyFailoverThreshold(req: SetFailoverRequest): Promise<AppSnapshot> {
      const chk = validateFailoverPct(req.failoverRemainingPct);
      if (!chk.ok) throwMockErr("ERR_VALIDATION", chk.message);
      return commitMock({
        ...mockState,
        proxyConfig: { ...mockState.proxyConfig, failoverRemainingPct: chk.value },
      });
    },

    async revealProxyApiKey(): Promise<RevealProxyKeyResponse> {
      return { secret: mockProxySecret };
    },

    async rotateProxyApiKey(): Promise<RotateProxyKeyResponse> {
      mockProxySecret = generateMockProxySecret();
      const suffix = mockProxySecret.slice(-4);
      const snap = commitMock({
        ...mockState,
        proxyConfig: { ...mockState.proxyConfig, keyLast4: suffix },
        proxyStatus:
          mockState.proxyStatus.state === "errored"
            ? { ...mockState.proxyStatus, state: "stopped", error: null }
            : mockState.proxyStatus,
      });
      return { secret: mockProxySecret, snapshot: snap };
    },

    async swapAntigravityAccount(
      req: SwapAntigravityRequest,
    ): Promise<SwapAntigravityResponse> {
      const target = mockState.antigravityAccounts.find(
        (a) => a.id === req.accountId,
      );
      if (!target) throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      if (mockState.activeAntigravityAccountId === req.accountId) {
        throwMockErr("ERR_INVALID_STATE", MESSAGES.MSG10);
      }
      const now = new Date().toISOString();
      const snapshot = commitMock({
        ...mockState,
        activeAntigravityAccountId: target.id,
        antigravityAccounts: mockState.antigravityAccounts.map((a) =>
          a.id === target.id ? { ...a, lastUsedAt: now, state: "active" } : a,
        ),
      });
      return {
        snapshot,
        handoffReminder: formatMsg("MSG13", { email: target.email }),
      };
    },

    async startAntigravityLogin(
      req: StartAgyLoginRequest,
    ): Promise<LoginStartedResponse> {
      const pendingId = `agy_login_${Date.now()}`;
      const prevId = mockState.activeAntigravityAccountId;
      mockLoginTimer = window.setTimeout(() => {
        const targetId = req.accountId ?? `agy_${Math.random().toString(16).slice(2, 10)}`;
        const existing = mockState.antigravityAccounts.find((a) => a.id === targetId);
        const email = existing?.email ?? "new.account@gmail.com";
        const nextAccounts = existing
          ? mockState.antigravityAccounts.map((a) =>
              a.id === targetId
                ? { ...a, state: "active" as const, lastUsedAt: new Date().toISOString() }
                : a,
            )
          : [
              ...mockState.antigravityAccounts,
              {
                id: targetId,
                email,
                name: email,
                initials: email.slice(0, 2).toUpperCase(),
                plan: "Pro",
                state: "active" as const,
                quota: null,
                lastUsedAt: new Date().toISOString(),
              },
            ];
        commitMock({
          ...mockState,
          activeAntigravityAccountId: targetId,
          antigravityAccounts: nextAccounts,
        });
        emitMock("agy-login-done", {
          pendingId,
          toolId: "antigravity",
          status: "success",
          accountId: targetId,
          previousAccountId: prevId,
          errorCode: null,
          message: "Đăng nhập Antigravity thành công.",
        });
      }, 900);
      return { pendingId, previousAccountId: prevId };
    },

    async cancelAntigravityLogin(req: CancelLoginRequest): Promise<AppSnapshot> {
      if (mockLoginTimer !== null) {
        window.clearTimeout(mockLoginTimer);
        mockLoginTimer = null;
      }
      emitMock("agy-login-done", {
        pendingId: req.pendingId,
        toolId: "antigravity",
        status: "cancelled",
        accountId: null,
        previousAccountId: mockState.activeAntigravityAccountId,
        errorCode: null,
        message: "Login cancelled",
      });
      return mockState;
    },

    async getAntigravityLoginStatus(): Promise<AntigravityManualStatus> {
      const agy = mockState.toolSetups.antigravity;
      if (!agy.detected || !agy.binaryPath) {
        return {
          installed: false,
          version: agy.version,
          loggedIn: false,
          email: null,
          message: "Chưa tìm thấy agy CLI. Kiểm tra đường dẫn trong Settings.",
        };
      }
      const active = mockState.antigravityAccounts.find(
        (a) => a.id === mockState.activeAntigravityAccountId,
      );
      return active
        ? {
            installed: true,
            version: agy.version,
            loggedIn: true,
            email: active.email,
            message: null,
          }
        : {
            installed: true,
            version: agy.version,
            loggedIn: false,
            email: null,
            message:
              "Chưa đăng nhập Antigravity CLI. Nhấn Sign in hoặc chạy `agy login`.",
          };
    },

    async detectCliSetups(): Promise<AppSnapshot> {
      return commitMock({ ...mockState });
    },

    async updateAppSettings(req: UpdateSettingsRequest): Promise<AppSnapshot> {
      if (req.proxyPort !== undefined) {
        const chk = validateProxyPort(req.proxyPort);
        if (!chk.ok) throwMockErr("ERR_VALIDATION", chk.message);
      }
      if (req.proxyMaxBodyMb !== undefined) {
        const chk = validateProxyMaxBodyMb(req.proxyMaxBodyMb);
        if (!chk.ok) throwMockErr("ERR_VALIDATION", chk.message);
      }
      const nextToolSetups = { ...mockState.toolSetups };
      if (req.codexBinaryPatch?.action === "manual") {
        nextToolSetups.codex = {
          ...nextToolSetups.codex,
          binaryPath: req.codexBinaryPatch.path,
          source: "manual",
          detected: true,
        };
      } else if (req.codexBinaryPatch?.action === "auto") {
        nextToolSetups.codex = {
          ...nextToolSetups.codex,
          binaryPath:
            "C:\\Users\\dev\\AppData\\Roaming\\fnm\\aliases\\default\\codex.cmd",
          source: "default",
          detected: true,
        };
      }
      if (req.agyBinaryPatch?.action === "manual") {
        nextToolSetups.antigravity = {
          ...nextToolSetups.antigravity,
          binaryPath: req.agyBinaryPatch.path,
          source: "manual",
          detected: true,
        };
      } else if (req.agyBinaryPatch?.action === "auto") {
        nextToolSetups.antigravity = {
          ...nextToolSetups.antigravity,
          binaryPath: "C:\\Users\\dev\\AppData\\Local\\agy\\bin\\agy.EXE",
          source: "default",
          detected: true,
        };
      }
      const nextPort = req.proxyPort ?? mockState.proxyConfig.port;
      const nextAllowLan = req.allowLan ?? mockState.proxyConfig.allowLan;
      const portOrModeChanged =
        nextPort !== mockState.proxyConfig.port ||
        nextAllowLan !== mockState.proxyConfig.allowLan;
      const nextProxyStatus =
        mockState.proxyStatus.state === "errored" && portOrModeChanged
          ? { ...mockState.proxyStatus, state: "stopped" as const, error: null }
          : mockState.proxyStatus;
      return commitMock({
        ...mockState,
        toolSetups: nextToolSetups,
        proxyConfig: {
          ...mockState.proxyConfig,
          allowLan: nextAllowLan,
          port: nextPort,
          maxBodyBytes:
            req.proxyMaxBodyMb !== undefined
              ? req.proxyMaxBodyMb * 1_048_576
              : mockState.proxyConfig.maxBodyBytes,
        },
        proxyStatus: nextProxyStatus,
        settings: {
          autoStartProxy: req.autoStartProxy ?? mockState.settings.autoStartProxy,
          autoRefreshCodexOauth:
            req.autoRefreshCodexOauth ?? mockState.settings.autoRefreshCodexOauth,
          launchOnStartup: req.launchOnStartup ?? mockState.settings.launchOnStartup,
          minimizeToTrayOnClose:
            req.minimizeToTrayOnClose ?? mockState.settings.minimizeToTrayOnClose,
        },
      });
    },

    async scanOrphanProfileDirs(): Promise<OrphanScanResponse> {
      const next = commitMock({ ...mockState });
      return { items: mockOrphans, summary: next.orphanSummary };
    },

    async deleteOrphanProfileDir(req: DeleteOrphanRequest): Promise<OrphanScanResponse> {
      const target = mockOrphans.find(
        (i) => i.toolId === req.toolId && i.id === req.id,
      );
      if (!target) throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      if (target.inUse) throwMockErr("ERR_CONFLICT", MESSAGES.MSG16);
      mockOrphans = mockOrphans.filter(
        (i) => !(i.toolId === req.toolId && i.id === req.id),
      );
      const next = commitMock({ ...mockState });
      return { items: mockOrphans, summary: next.orphanSummary };
    },

    async windowControl(req: WindowControlRequest): Promise<EmptyResponse> {
      if (req.action === "open_main" && req.initialTab) {
        emitMock("navigate-tab", {
          tab: req.initialTab,
          focusAccountId: req.focusAccountId ?? null,
        });
      }
      return {};
    },

    async updateCliTool(req: UpdateCliRequest): Promise<UpdateCliResponse> {
      if (req.toolId === "codex") {
        const prev = mockState.toolSetups.codex.version;
        const nextVer = "codex-cli 0.178.0";
        const nextSnapshot = commitMock({
          ...mockState,
          toolSetups: {
            ...mockState.toolSetups,
            codex: {
              ...mockState.toolSetups.codex,
              detected: true,
              version: nextVer,
              latestVersion: "0.178.0",
              updateAvailable: false,
              versionCheckedAt: new Date().toISOString(),
            },
          },
        });
        const updated = prev !== nextVer;
        return {
          snapshot: nextSnapshot,
          toolId: "codex",
          previousVersion: prev,
          currentVersion: nextVer,
          updated,
          message: updated
            ? formatMsg("MSG31", { toolName: "Codex", version: "0.178.0" })
            : "Codex CLI đã ở phiên bản mới nhất (0.178.0).",
        };
      }
      const prev = mockState.toolSetups.antigravity.version;
      const nextVer = "1.5.31";
      const nextSnapshot = commitMock({
        ...mockState,
        toolSetups: {
          ...mockState.toolSetups,
          antigravity: {
            ...mockState.toolSetups.antigravity,
            detected: true,
            version: nextVer,
            latestVersion: null,
            updateAvailable: false,
            versionCheckedAt: null,
          },
        },
      });
      const updated = prev !== nextVer;
      return {
        snapshot: nextSnapshot,
        toolId: "antigravity",
        previousVersion: prev,
        currentVersion: nextVer,
        updated,
        message: updated
          ? formatMsg("MSG31", { toolName: "Antigravity", version: nextVer })
          : `Antigravity CLI đã ở phiên bản mới nhất (${nextVer}).`,
      };
    },

    async getToday(): Promise<TodayView> {
      const localDate = getMachineLocalDateString();
      const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
      const now = Date.now();
      const slots = mockState.codexAccounts.map((acc) => ({
        accountId: acc.id,
        serving: mockState.proxyStatus.servingAccountId === acc.id,
        eligible:
          acc.poolEnabled &&
          acc.state !== "needs-login" &&
          !(acc.weeklyLock?.enabled && acc.weeklyLock.locked) &&
          (acc.quota?.fiveHour.remainingPct ?? 0) > mockState.proxyConfig.failoverRemainingPct,
        reason: acc.state === "needs-login" ? ("login" as const) : null,
        observedAt: acc.quota?.updatedAt ?? null,
        fiveHour: acc.quota?.fiveHour ?? {
          label: "5-hour left",
          remainingPct: null,
          resetAt: null,
        },
        weekly: acc.quota?.weekly ?? {
          label: "Weekly left",
          remainingPct: null,
          resetAt: null,
        },
      }));
      return {
        localDate,
        zone,
        revision: mockOpsRevision,
        rules: mockOpsRules.map((r) => ({ ...r, days: [...r.days] })),
        runs: mockOpsRuns.map((r) => ({ ...r })),
        upcoming: mockOpsRules
          .filter((r) => r.enabled)
          .slice(0, 5)
          .map((r) => ({
            ruleId: r.id,
            accountId: r.accountId,
            dueAt: new Date(now + 45 * 60_000).toISOString(),
          })),
        slots,
        recovery: "idle",
        lastSuccessAt: mockCleared ? null : new Date(now - 90_000).toISOString(),
        recent: mockCleared ? [] : mockSwitches.slice(0, 50),
        alerts: mockOpsAlerts,
        storage: "ok",
      };
    },

    async saveSchedule(req: ScheduleWriteRequest): Promise<TodayView> {
      const validIds = new Set(mockState.codexAccounts.map((a) => a.id));
      const check = validateScheduleRules(req.rules, validIds);
      if (!check.ok) {
        throwMockErr("ERR_VALIDATION", check.message);
      }
      if (Number(req.expectedRevision) !== mockOpsRevision) {
        throwMockErr("ERR_CONFLICT", "Schedule revision changed");
      }
      mockOpsRevision += 1;
      mockOpsRules = req.rules.map((r) => ({ ...r, days: [...r.days] }));
      emitMock("ops-changed", { area: "today" });
      return mockApi.getToday();
    },

    async runDiagnostics(req: DiagnosticQuery = {}): Promise<DiagnosticReport> {
      const checkedAt = new Date().toISOString();
      const targetAcc = req.accountId
        ? mockState.codexAccounts.find((a) => a.id === req.accountId)
        : mockState.codexAccounts[0];
      if (req.accountId && !targetAcc) {
        throwMockErr("ERR_NOT_FOUND", "Account not found");
      }
      const cliOk = mockState.toolSetups.codex.detected;
      const profileOk = Boolean(targetAcc && targetAcc.state !== "needs-login");
      const proxyOk = mockState.proxyStatus.state === "running";
      mockLastDiagnosticAt = checkedAt;
      mockLastDiagnosticAccountId = req.accountId ?? null;
      return {
        checkedAt,
        steps: [
          {
            key: "cli",
            status: cliOk ? "pass" : "fail",
            code: cliOk ? null : "missing",
            at: checkedAt,
          },
          {
            key: "profile",
            status: !cliOk ? "skipped" : profileOk ? "pass" : "fail",
            code: !cliOk ? "missing" : profileOk ? null : "invalid",
            at: checkedAt,
          },
          {
            key: "proxy",
            status: proxyOk ? "pass" : "fail",
            code: proxyOk ? null : "stopped",
            at: checkedAt,
          },
          {
            key: "models",
            status: proxyOk ? "pass" : "skipped",
            code: proxyOk ? null : "stopped",
            at: checkedAt,
          },
          {
            key: "client",
            status: "manual",
            code: null,
            at: checkedAt,
          },
        ],
      };
    },

    async prepareAssistance(req: AssistanceQuery): Promise<AssistancePreview> {
      const generatedAt = new Date().toISOString();
      const diagFresh =
        mockLastDiagnosticAt !== null &&
        Date.now() - Date.parse(mockLastDiagnosticAt) < 5 * 60_000 &&
        (req.accountId ?? null) === mockLastDiagnosticAccountId;
      const diagNote = diagFresh
        ? `Recent diagnostics (${mockLastDiagnosticAt}): proxy=${mockState.proxyStatus.state}, cli=detected.`
        : "No diagnostics snapshot in the last 5 minutes for this slot.";
      const port = mockState.proxyConfig.port;
      const textByKind: Record<AssistanceQuery["kind"], string> = {
        install: `Windows Codex CLI check:\n1. Run codex --version in PowerShell.\n2. Expected CLI version format verified in Settings.\n3. ${diagNote}`,
        import: "Isolated ~/.codex import:\n- Copy credentials into an isolated AI Switcher profile directory.\n- Never modify or overwrite existing ~/.codex defaults.",
        provider: `Local Codex Proxy setup:\n- base_url: http://127.0.0.1:${port}/v1\n- model: <MODEL>\n- auth: Bearer <PROXY_API_KEY>\n- Back up config.toml before editing and roll back if needed.`,
        synara: `Synara client configuration:\n- Endpoint: http://127.0.0.1:${port}/v1\n- Key placeholder: <PROXY_API_KEY>\n- Model placeholder: <MODEL>\n- Back up client settings before switching providers.`,
        troubleshoot: `Switcher Ops troubleshooting:\n- Host: Windows\n- Proxy port: ${port}\n- ${diagNote}`,
        report: `Diagnostic summary report:\n- Host: Windows\n- Loopback: 127.0.0.1:${port}\n- ${diagNote}`,
      };
      return { text: textByKind[req.kind], generatedAt };
    },

    async getUsage(req: UsageQuery): Promise<UsageView> {
      const rangeCheck = validateUsageRange(req.from, req.to);
      if (!rangeCheck.ok) {
        throwMockErr("ERR_VALIDATION", rangeCheck.message);
      }
      if (mockCleared) {
        const emptyStats: UsageStats = {
          requests: 0,
          successes: 0,
          errors: 0,
          cancelled: 0,
          attempts: 0,
          retries: 0,
          failovers: 0,
          input: null,
          output: null,
          cached: null,
          uncached: null,
          hitPct: null,
          missPct: null,
          requestsWithHitPct: null,
          p50Input: null,
          p95Input: null,
          p50TtftMs: null,
          p95DurationMs: null,
          coverage: {
            inputN: 0,
            outputN: 0,
            pairedN: 0,
            hitRequestDenom: 0,
            promptN: 0,
            ttftN: 0,
            durationN: 0,
          },
        };
        return {
          summary: emptyStats,
          buckets: [],
          bySlot: [],
          byModel: [],
          switches: [],
          nextOffset: null,
          storage: "ok",
        };
      }
      const { summary, bySlot, byModel, buckets } = buildMockUsageMetrics(req.from, req.to, req.accountId ?? null, req.model ?? null);
      const filteredSwitches = mockSwitches.filter(
        (sw) =>
          (!req.accountId || sw.fromSlot === req.accountId || sw.toSlot === req.accountId) &&
          (!req.model || sw.model === req.model),
      );
      const offset = req.offset ?? 0;
      const page = filteredSwitches.slice(offset, offset + 50);
      return {
        summary,
        buckets,
        bySlot,
        byModel,
        switches: page,
        nextOffset: offset + 50 < filteredSwitches.length ? offset + 50 : null,
        storage: "ok",
      };
    },

    async getSwitchDetail(req: SwitchQuery): Promise<SwitchDetail> {
      if (mockCleared) {
        throwMockErr("ERR_NOT_FOUND", "Switch not found");
      }
      const sw = mockSwitches.find((item) => item.id === req.switchId);
      if (!sw) {
        throwMockErr("ERR_NOT_FOUND", "Switch not found");
      }
      if (sw.kind === "serving") {
        return {
          event: sw,
          before: null,
          after: null,
          deltaUncached: null,
          deltaHitPp: null,
          reason: "serving_only",
        };
      }
      return {
        event: sw,
        before: {
          at: new Date(Date.parse(sw.at) - 18_000).toISOString(),
          accountId: sw.fromSlot ?? "default-codex",
          input: 10_000,
          cached: 8_000,
          uncached: 2_000,
          hitPct: 80.0,
          ttftMs: 240,
          durationMs: 1450,
          fiveHour: { label: "5-hour left", remainingPct: 4.0, resetAt: null },
          weekly: { label: "Weekly left", remainingPct: 54.0, resetAt: null },
          observedAt: new Date(Date.parse(sw.at) - 60_000).toISOString(),
        },
        after: {
          at: sw.at,
          accountId: sw.toSlot ?? "cdx_a1b2c3d4",
          input: 11_000,
          cached: 2_000,
          uncached: 9_000,
          hitPct: 18.1818181818,
          ttftMs: 390,
          durationMs: 1820,
          fiveHour: { label: "5-hour left", remainingPct: 99.0, resetAt: null },
          weekly: { label: "Weekly left", remainingPct: 82.5, resetAt: null },
          observedAt: new Date(Date.parse(sw.at) - 30_000).toISOString(),
        },
        deltaUncached: 7_000,
        deltaHitPp: -61.8181818182,
        reason: null,
      };
    },

    async clearTelemetry(req: ClearTelemetryQuery): Promise<ClearResult> {
      if (!req.confirm) {
        throwMockErr("ERR_VALIDATION", "Confirmation required");
      }
      mockCleared = true;
      mockClearEpoch += 1;
      emitMock("ops-changed", { area: "usage" });
      emitMock("ops-changed", { area: "today" });
      return {
        clearedAt: new Date().toISOString(),
        epoch: mockClearEpoch,
      };
    },

    async exportUsage(req: ExportUsageQuery): Promise<ExportView> {
      const usage = await mockApi.getUsage(req);
      return {
        version: 1,
        from: req.from,
        to: req.to,
        summary: usage.summary,
        buckets: usage.buckets,
        bySlot: usage.bySlot.map((g, i) => ({ key: `Slot ${i + 1}`, stats: g.stats })),
        byModel: usage.byModel,
        storage: usage.storage,
      };
    },

    async retryWakeup(req: RetryWakeupQuery): Promise<WakeupRun> {
      const target = mockOpsRuns.find((r) => r.id === req.runId);
      if (!target) {
        throwMockErr("ERR_NOT_FOUND", "Wakeup run not found");
      }
      if (!target.retryable || target.sentAt !== null) {
        throwMockErr("ERR_INVALID_STATE", "Wakeup run cannot be retried");
      }
      target.status = "queued";
      target.reason = null;
      target.retryable = false;
      emitMock("ops-changed", { area: "today" });
      return { ...target };
    },

    async createProxyApiKey(req: CreateProxyKeyRequest): Promise<CreateProxyKeyResponse> {
      const nameChk = validateProxyKeyName(req.name);
      if (!nameChk.ok) {
        throwMockErr("ERR_VALIDATION", nameChk.message);
      }
      if (mockState.proxyConfig.extraKeys.length >= MAX_PROXY_EXTRA_KEYS) {
        throwMockErr("ERR_CONFLICT", MESSAGES.MSG34);
      }
      const hex = Math.floor(Math.random() * 0xffff_ffff)
        .toString(16)
        .padStart(8, "0");
      const id = `pkey_${hex}`;
      const secret = generateMockProxySecret();
      const key: ProxyApiKeyMeta = {
        id,
        name: nameChk.value,
        keyPrefix: "aisw_",
        keyLast4: secret.slice(-4),
        enabled: true,
        createdAt: new Date().toISOString(),
        lastUsedAt: null,
      };
      mockExtraKeySecrets.set(id, secret);
      const snapshot = commitMock({
        ...mockState,
        proxyConfig: {
          ...mockState.proxyConfig,
          extraKeys: [...mockState.proxyConfig.extraKeys, key],
        },
      });
      return { key, secret, snapshot };
    },

    async revealProxyExtraKey(req: ProxyKeyIdRequest): Promise<RevealProxyKeyResponse> {
      assertMockProxyKeyId(req.keyId);
      const meta = mockState.proxyConfig.extraKeys.find((k) => k.id === req.keyId);
      const secret = mockExtraKeySecrets.get(req.keyId);
      if (!meta || !secret) {
        throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      }
      return { secret };
    },

    async setProxyKeyEnabled(req: SetProxyKeyEnabledRequest): Promise<AppSnapshot> {
      assertMockProxyKeyId(req.keyId);
      if (!mockState.proxyConfig.extraKeys.some((k) => k.id === req.keyId)) {
        throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      }
      if (req.enabled && !mockExtraKeySecrets.has(req.keyId)) {
        throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      }
      return commitMock({
        ...mockState,
        proxyConfig: {
          ...mockState.proxyConfig,
          extraKeys: mockState.proxyConfig.extraKeys.map((k) =>
            k.id === req.keyId ? { ...k, enabled: req.enabled } : k,
          ),
        },
      });
    },

    async renameProxyExtraKey(req: RenameProxyKeyRequest): Promise<AppSnapshot> {
      assertMockProxyKeyId(req.keyId);
      const nameChk = validateProxyKeyName(req.name);
      if (!nameChk.ok) {
        throwMockErr("ERR_VALIDATION", nameChk.message);
      }
      if (!mockState.proxyConfig.extraKeys.some((k) => k.id === req.keyId)) {
        throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      }
      return commitMock({
        ...mockState,
        proxyConfig: {
          ...mockState.proxyConfig,
          extraKeys: mockState.proxyConfig.extraKeys.map((k) =>
            k.id === req.keyId ? { ...k, name: nameChk.value } : k,
          ),
        },
      });
    },

    async deleteProxyExtraKey(req: ProxyKeyIdRequest): Promise<AppSnapshot> {
      assertMockProxyKeyId(req.keyId);
      if (!mockState.proxyConfig.extraKeys.some((k) => k.id === req.keyId)) {
        throwMockErr("ERR_NOT_FOUND", MESSAGES.MSG20);
      }
      mockExtraKeySecrets.delete(req.keyId);
      return commitMock({
        ...mockState,
        proxyConfig: {
          ...mockState.proxyConfig,
          extraKeys: mockState.proxyConfig.extraKeys.filter((k) => k.id !== req.keyId),
        },
      });
    },
  };

  return {
    api: mockApi,
    async listenEvent(eventName, handler) {
      mockListeners[eventName].add(handler);
      return () => {
        mockListeners[eventName].delete(handler);
      };
    },
  };
}

let cachedDevMock: { api: ApiClient; listenEvent: ListenEventFn } | null = null;
function getDevMock(): { api: ApiClient; listenEvent: ListenEventFn } {
  if (!cachedDevMock) {
    cachedDevMock = createBrowserDevMock();
  }
  return cachedDevMock;
}

function getClient(): ApiClient {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return getDevMock().api;
  }
  return tauriApi;
}

// ---------------------------------------------------------------------------
// Unified IPC API (42 Commands + 8 Event Channels)
// ---------------------------------------------------------------------------

export const api: ApiClient = {
  loadSnapshot: () => getClient().loadSnapshot(),
  getSnapshot: () => getClient().getSnapshot(),
  refreshAllQuotas: (req) => getClient().refreshAllQuotas(req),
  refreshSingleAccount: (req) => getClient().refreshSingleAccount(req),
  importDefaultCodexAccount: (req) => getClient().importDefaultCodexAccount(req),
  startCodexLogin: (req) => getClient().startCodexLogin(req),
  cancelCodexLogin: (req) => getClient().cancelCodexLogin(req),
  reorderCodexQueue: (req) => getClient().reorderCodexQueue(req),
  setCodexPoolEnabled: (req) => getClient().setCodexPoolEnabled(req),
  setCodexWeeklyLock: (req) => getClient().setCodexWeeklyLock(req),
  primeCodexNow: (req) => getClient().primeCodexNow(req),
  renameAccount: (req) => getClient().renameAccount(req),
  deleteAccount: (req) => getClient().deleteAccount(req),
  startCodexProxy: () => getClient().startCodexProxy(),
  stopCodexProxy: () => getClient().stopCodexProxy(),
  setProxyFailoverThreshold: (req) => getClient().setProxyFailoverThreshold(req),
  revealProxyApiKey: () => getClient().revealProxyApiKey(),
  rotateProxyApiKey: () => getClient().rotateProxyApiKey(),
  swapAntigravityAccount: (req) => getClient().swapAntigravityAccount(req),
  startAntigravityLogin: (req) => getClient().startAntigravityLogin(req),
  cancelAntigravityLogin: (req) => getClient().cancelAntigravityLogin(req),
  getAntigravityLoginStatus: () => getClient().getAntigravityLoginStatus(),
  detectCliSetups: () => getClient().detectCliSetups(),
  updateAppSettings: (req) => getClient().updateAppSettings(req),
  scanOrphanProfileDirs: () => getClient().scanOrphanProfileDirs(),
  deleteOrphanProfileDir: (req) => getClient().deleteOrphanProfileDir(req),
  windowControl: (req) => getClient().windowControl(req),
  updateCliTool: (req) => getClient().updateCliTool(req),
  getToday: () => getClient().getToday(),
  saveSchedule: (req) => getClient().saveSchedule(req),
  runDiagnostics: (req) => getClient().runDiagnostics(req),
  prepareAssistance: (req) => getClient().prepareAssistance(req),
  getUsage: (req) => getClient().getUsage(req),
  getSwitchDetail: (req) => getClient().getSwitchDetail(req),
  clearTelemetry: (req) => getClient().clearTelemetry(req),
  exportUsage: (req) => getClient().exportUsage(req),
  retryWakeup: (req) => getClient().retryWakeup(req),
  createProxyApiKey: (req) => getClient().createProxyApiKey(req),
  revealProxyExtraKey: (req) => getClient().revealProxyExtraKey(req),
  setProxyKeyEnabled: (req) => getClient().setProxyKeyEnabled(req),
  renameProxyExtraKey: (req) => getClient().renameProxyExtraKey(req),
  deleteProxyExtraKey: (req) => getClient().deleteProxyExtraKey(req),
};

export async function listenEvent<K extends keyof AppEventMap>(
  eventName: K,
  handler: (payload: AppEventMap[K]) => void,
): Promise<UnlistenFn> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return getDevMock().listenEvent(eventName, handler);
  }
  return listen<AppEventMap[K]>(eventName, (event) => {
    handler(event.payload);
  });
}
