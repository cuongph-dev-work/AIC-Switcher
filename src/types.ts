export type ToolId = "codex" | "antigravity";

export type AccountState = "idle" | "active" | "exhausted" | "needs-login";

export type PoolMemberRuntimeState =
  | "available"
  | "exhausted"
  | "coolingDown"
  | "errored"
  | "excluded";

export type ProxyServerState = "stopped" | "running" | "errored";

export type CliSetupSource = "default" | "path" | "manual";

export type AntigravityBucketGroupId = "gemini" | "claude_gpt";

export type FailoverThreshold = 10 | 5 | 0;

export type FailoverReason =
  | "quota_threshold"
  | "rate_limit_429"
  | "upstream_5xx"
  | "auth_401"
  | "weekly_lock"
  | "network_error"
  | "queue_reordered"
  | "pool_disabled"
  | "account_removed";

export type ErrorCode =
  | "ERR_VALIDATION"
  | "ERR_UNAUTHORIZED"
  | "ERR_NOT_FOUND"
  | "ERR_CONFLICT"
  | "ERR_INVALID_STATE"
  | "ERR_CLI_MISSING"
  | "ERR_CREDENTIAL_STORE"
  | "ERR_UPSTREAM"
  | "ERR_RATE_LIMITED"
  | "ERR_PAYLOAD_TOO_LARGE"
  | "ERR_UNSUPPORTED_MEDIA_TYPE"
  | "UNSUPPORTED_PLATFORM";

export type PrimeNowKind = "success" | "info" | "error";

export type LoginStatus = "success" | "cancelled" | "error";

export type WindowControlTab = "codex" | "antigravity" | "settings";

export type AppTab = "today" | "codex" | "usage" | "antigravity" | "settings";

export type StartCodexLoginMode = "new_profile" | "relogin";

export type StartAgyLoginMode = "add_new" | "reauth";

export type WindowControlAction =
  | "minimize"
  | "maximize_toggle"
  | "close"
  | "open_main"
  | "hide_tray"
  | "hide_to_tray"
  | "quit_app";

export type BinaryPathPatch =
  | { action: "keep" }
  | { action: "auto" }
  | { action: "manual"; path: string };

export interface QuotaWindow {
  label: string;
  remainingPct: number | null;
  resetAt: string | null;
}

export interface AntigravityBucketGroup {
  group: AntigravityBucketGroupId;
  title: string;
  subtitle: string;
  fiveHour: QuotaWindow;
  weekly: QuotaWindow;
}

export interface QuotaInfo {
  fiveHour: QuotaWindow;
  weekly: QuotaWindow;
  antigravityBuckets: AntigravityBucketGroup[] | null;
  plan: string | null;
  resetCreditsAvailable: number | null;
  primeAvailable: boolean | null;
  rateLimitedUntil: string | null;
  updatedAt: string | null;
  error: string | null;
}

export interface WeeklyLock {
  enabled: boolean;
  remainingThreshold: number;
  locked: boolean;
}

export interface CodexAccount {
  id: string;
  name: string;
  email: string | null;
  plan: string | null;
  isDefault: boolean;
  order: number;
  state: AccountState;
  runtimeState: PoolMemberRuntimeState;
  cooldownUntil: string | null;
  poolEnabled: boolean;
  weeklyLock: WeeklyLock | null;
  quota: QuotaInfo | null;
  lastUsedAt: string | null;
}

export interface AntigravityAccount {
  id: string;
  email: string;
  name: string;
  initials: string;
  plan: string | null;
  state: AccountState;
  quota: QuotaInfo | null;
  lastUsedAt: string | null;
}

export interface ProxyApiKeyMeta {
  id: string;
  name: string;
  keyPrefix: string;
  keyLast4: string;
  enabled: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface ProxyConfig {
  bindHost: "127.0.0.1" | "0.0.0.0";
  allowLan: boolean;
  port: number;
  maxBodyBytes: number;
  failoverRemainingPct: FailoverThreshold;
  keyPrefix: string;
  keyLast4: string;
  extraKeys: ProxyApiKeyMeta[];
}

export interface ProxyStatus {
  state: ProxyServerState;
  baseUrl: string;
  lanBaseUrls: string[];
  servingAccountId: string | null;
  servingAccountName: string | null;
  error: string | null;
}

export interface AppSettings {
  autoStartProxy: boolean;
  autoRefreshCodexOauth: boolean;
  launchOnStartup: boolean;
  minimizeToTrayOnClose: boolean;
}

export interface CliSetupInfo {
  toolId: ToolId;
  binaryPath: string | null;
  defaultConfigDir: string | null;
  detected: boolean;
  version: string | null;
  source: CliSetupSource;
  latestVersion: string | null;
  updateAvailable: boolean;
  versionCheckedAt: string | null;
}

export interface ToolSetupsSnapshot {
  codex: CliSetupInfo;
  antigravity: CliSetupInfo;
}

export interface OrphanAccountDir {
  toolId: ToolId;
  id: string;
  path: string;
  sizeBytes: number;
  sizeLabel: string;
  inUse: boolean;
}

export interface OrphanSummary {
  count: number;
  totalSizeBytes: number;
  totalSizeLabel: string;
}

export interface CliUpdateCapabilities {
  codex: boolean;
  agy: boolean;
}

export interface PlatformCapabilities {
  os: "windows" | "macos";
  arch: "arm64" | "x64";
  supportsCodex: boolean;
  supportsAgyLogin: boolean;
  supportsAgySwitch: boolean;
  supportsLaunchAtLogin: boolean;
  supportsNotifications: boolean;
  supportsCliUpdate: CliUpdateCapabilities;
  usesNativeWindowControls: boolean;
}

export interface AntigravityManualStatus {
  installed: boolean;
  version: string | null;
  loggedIn: boolean;
  email: string | null;
  message: string | null;
}

export interface AppSnapshot {
  codexAccounts: CodexAccount[];
  antigravityAccounts: AntigravityAccount[];
  activeAntigravityAccountId: string | null;
  enabledPoolCount: number;
  totalCodexCount: number;
  proxyConfig: ProxyConfig;
  proxyStatus: ProxyStatus;
  settings: AppSettings;
  toolSetups: ToolSetupsSnapshot;
  orphanSummary: OrphanSummary;
  warnings: string[];
  platformCapabilities: PlatformCapabilities;
}

export interface FailoverEvent {
  fromAccountId: string;
  fromAccountName: string;
  toAccountId: string | null;
  toAccountName: string | null;
  reason: FailoverReason;
  timestamp: string;
}

export interface PrimeNowDoneEvent {
  accountId: string;
  accountName: string;
  kind: PrimeNowKind;
  message: string;
}

export interface LoginDoneEvent {
  pendingId: string;
  toolId: ToolId;
  status: LoginStatus;
  accountId: string | null;
  previousAccountId: string | null;
  errorCode: ErrorCode | null;
  message: string;
}

export interface NavigateTabEvent {
  tab: WindowControlTab;
  focusAccountId: string | null;
}

export interface ErrorPayload {
  code: ErrorCode;
  message: string;
  retryAfterSeconds?: number;
}

// ---------------------------------------------------------------------------
// CMD-01..CMD-26 IPC Request & Response Types
// ---------------------------------------------------------------------------

export type EmptyResponse = Record<string, never>;

export interface RefreshAllRequest {
  toolId: ToolId | null;
  force: boolean;
}

export interface RefreshAccountRequest {
  toolId: ToolId;
  accountId: string;
}

export interface ImportDefaultCodexRequest {
  name: string;
}

export interface StartCodexLoginRequest {
  mode: StartCodexLoginMode;
  name?: string;
  accountId?: string;
}

export interface LoginStartedResponse {
  pendingId: string;
  previousAccountId: string | null;
}

export interface CancelLoginRequest {
  pendingId: string;
}

export interface ReorderCodexRequest {
  orderedAccountIds: string[];
}

export interface SetPoolEnabledRequest {
  accountId: string;
  enabled: boolean;
}

export interface SetWeeklyLockRequest {
  accountId: string;
  enabled: boolean;
  remainingThreshold: number;
}

export interface PrimeNowRequest {
  accountId: string;
}

export interface PrimeNowAcceptedResponse {
  kind: string;
  message: string;
}

export interface RenameAccountRequest {
  toolId: ToolId;
  accountId: string;
  name: string;
}

export interface DeleteAccountRequest {
  toolId: ToolId;
  accountId: string;
  deleteProfileData: boolean;
}

export interface SetFailoverRequest {
  failoverRemainingPct: FailoverThreshold;
}

export interface RevealProxyKeyResponse {
  secret: string;
}

export interface RotateProxyKeyResponse {
  secret: string;
  snapshot: AppSnapshot;
}

export interface CreateProxyKeyRequest {
  name: string;
}

export interface CreateProxyKeyResponse {
  key: ProxyApiKeyMeta;
  secret: string;
  snapshot: AppSnapshot;
}

export interface ProxyKeyIdRequest {
  keyId: string;
}

export interface SetProxyKeyEnabledRequest {
  keyId: string;
  enabled: boolean;
}

export interface RenameProxyKeyRequest {
  keyId: string;
  name: string;
}

export interface SwapAntigravityRequest {
  accountId: string;
}

export interface SwapAntigravityResponse {
  snapshot: AppSnapshot;
  handoffReminder: string;
}

export interface StartAgyLoginRequest {
  mode: StartAgyLoginMode;
  accountId?: string;
}

export interface UpdateSettingsRequest {
  codexBinaryPatch?: BinaryPathPatch;
  agyBinaryPatch?: BinaryPathPatch;
  proxyPort?: number;
  proxyMaxBodyMb?: number;
  allowLan?: boolean;
  autoStartProxy?: boolean;
  autoRefreshCodexOauth?: boolean;
  launchOnStartup?: boolean;
  minimizeToTrayOnClose?: boolean;
}

export interface OrphanScanResponse {
  items: OrphanAccountDir[];
  summary: OrphanSummary;
}

export interface DeleteOrphanRequest {
  toolId: ToolId;
  id: string;
}

export interface WindowControlRequest {
  action: WindowControlAction;
  initialTab?: WindowControlTab;
  focusAccountId?: string;
}

export interface UpdateCliRequest {
  toolId: ToolId;
}

export interface UpdateCliResponse {
  snapshot: AppSnapshot;
  toolId: ToolId;
  previousVersion: string | null;
  currentVersion: string | null;
  updated: boolean;
  message: string;
}

// ---------------------------------------------------------------------------
// CMD-28..CMD-36 Switcher Ops Types (mirrored from src-tauri/src/models/ops.rs)
// ---------------------------------------------------------------------------

export type OpsCounter = number | string;
export type OpsSignedCounter = number | string;

export type StorageState = "ok" | "partial" | "unavailable";

export type RecoveryState = "idle" | "checking" | "restored" | "degraded";

export type RunStatus =
  | "queued"
  | "checking"
  | "sending"
  | "verifying"
  | "confirmed"
  | "skipped"
  | "failed"
  | "unconfirmed";

export type RunReason =
  | "recovery"
  | "serving"
  | "paused"
  | "login"
  | "locked"
  | "cooldown"
  | "removed"
  | "changed"
  | "exhausted"
  | "active"
  | "unknown"
  | "busy"
  | "missed"
  | "expired"
  | "interrupted"
  | "preflight"
  | "http";

export type AssistanceKind =
  | "install"
  | "import"
  | "provider"
  | "synara"
  | "troubleshoot"
  | "report";

export type DiagnosticKey = "cli" | "profile" | "proxy" | "models" | "client";

export type DiagnosticStatus = "pass" | "fail" | "skipped" | "manual";

export type DiagnosticCode =
  | "missing"
  | "invalid"
  | "stopped"
  | "occupied"
  | "unauthorized"
  | "timeout"
  | "unreachable";

export type AlertKind =
  | "login"
  | "recovery"
  | "wake_failed"
  | "wake_unknown"
  | "pool_empty";

export type AlertAction = "relogin" | "diagnose" | "retry" | "detail" | "pool";

export type OpsArea = "today" | "usage" | "diagnostics";

export type SwitchKind = "serving" | "session";

export type SwitchReason =
  | "quota_threshold"
  | "rate_limit_429"
  | "upstream_5xx"
  | "auth_401"
  | "weekly_lock"
  | "network_error"
  | "queue_reordered"
  | "pool_disabled"
  | "account_removed"
  | "observed";

export type MissingSampleReason =
  | "missing_usage"
  | "missing_sample"
  | "serving_only";

export type TodayQuery = Record<string, never>;

export interface ScheduleRule {
  id: string;
  accountId: string;
  enabled: boolean;
  days: number[];
  time: string;
}

export interface ScheduleWriteRequest {
  expectedRevision: OpsCounter;
  rules: ScheduleRule[];
}

export interface UpcomingOccurrence {
  ruleId: string;
  accountId: string;
  dueAt: string;
}

export interface WakeupRun {
  id: string;
  ruleId: string;
  accountId: string;
  dueAt: string;
  status: RunStatus;
  reason: RunReason | null;
  retryable: boolean;
  sentAt: string | null;
  finishedAt: string | null;
}

export interface SlotHealth {
  accountId: string;
  serving: boolean;
  eligible: boolean;
  reason: RunReason | null;
  observedAt: string | null;
  fiveHour: QuotaWindow;
  weekly: QuotaWindow;
}

export interface SwitchEvent {
  id: string;
  at: string;
  kind: SwitchKind;
  fromSlot: string | null;
  toSlot: string | null;
  reason: SwitchReason;
  model: string | null;
  beforeId: string | null;
  afterId: string | null;
}

export interface OpsAlert {
  id: string;
  kind: AlertKind;
  accountId: string | null;
  runId: string | null;
  action: AlertAction;
}

export interface TodayView {
  localDate: string;
  zone: string;
  revision: OpsCounter;
  rules: ScheduleRule[];
  runs: WakeupRun[];
  upcoming: UpcomingOccurrence[];
  slots: SlotHealth[];
  recovery: RecoveryState;
  lastSuccessAt: string | null;
  recent: SwitchEvent[];
  alerts: OpsAlert[];
  storage: StorageState;
}

export interface DiagnosticQuery {
  accountId?: string | null;
}

export interface DiagnosticStep {
  key: DiagnosticKey;
  status: DiagnosticStatus;
  code: DiagnosticCode | null;
  at: string;
}

export interface DiagnosticReport {
  checkedAt: string;
  steps: DiagnosticStep[];
}

export interface AssistanceQuery {
  kind: AssistanceKind;
  accountId?: string | null;
}

export interface AssistancePreview {
  text: string;
  generatedAt: string;
}

export interface UsageQuery {
  from: string;
  to: string;
  accountId?: string | null;
  model?: string | null;
  offset?: number | null;
}

export interface ExportUsageQuery {
  from: string;
  to: string;
  accountId?: string | null;
  model?: string | null;
}

export interface UsageCoverage {
  inputN: OpsCounter;
  outputN: OpsCounter;
  pairedN: OpsCounter;
  hitRequestDenom: OpsCounter;
  promptN: OpsCounter;
  ttftN: OpsCounter;
  durationN: OpsCounter;
}

export interface UsageStats {
  requests: OpsCounter;
  successes: OpsCounter;
  errors: OpsCounter;
  cancelled: OpsCounter;
  attempts: OpsCounter;
  retries: OpsCounter;
  failovers: OpsCounter;
  input: OpsCounter | null;
  output: OpsCounter | null;
  cached: OpsCounter | null;
  uncached: OpsCounter | null;
  hitPct: number | null;
  missPct: number | null;
  requestsWithHitPct: number | null;
  p50Input: OpsCounter | null;
  p95Input: OpsCounter | null;
  p50TtftMs: OpsCounter | null;
  p95DurationMs: OpsCounter | null;
  coverage: UsageCoverage;
}

export interface UsageBucket {
  start: string;
  end: string;
  stats: UsageStats;
}

export interface UsageGroup {
  key: string;
  stats: UsageStats;
}

export interface UsageView {
  summary: UsageStats;
  buckets: UsageBucket[];
  bySlot: UsageGroup[];
  byModel: UsageGroup[];
  switches: SwitchEvent[];
  nextOffset: number | null;
  storage: StorageState;
}

export interface SwitchQuery {
  switchId: string;
}

export interface SwitchSample {
  at: string;
  accountId: string;
  input: OpsCounter | null;
  cached: OpsCounter | null;
  uncached: OpsCounter | null;
  hitPct: number | null;
  ttftMs: OpsCounter | null;
  durationMs: OpsCounter;
  fiveHour: QuotaWindow | null;
  weekly: QuotaWindow | null;
  observedAt: string | null;
}

export interface SwitchDetail {
  event: SwitchEvent;
  before: SwitchSample | null;
  after: SwitchSample | null;
  deltaUncached: OpsSignedCounter | null;
  deltaHitPp: number | null;
  reason: MissingSampleReason | null;
}

export interface ClearTelemetryQuery {
  confirm: boolean;
}

export interface ClearResult {
  clearedAt: string;
  epoch: OpsCounter;
}

export interface ExportView {
  version: number;
  from: string;
  to: string;
  summary: UsageStats;
  buckets: UsageBucket[];
  bySlot: UsageGroup[];
  byModel: UsageGroup[];
  storage: StorageState;
}

export interface RetryWakeupQuery {
  runId: string;
}

export interface OpsChangedEvent {
  area: OpsArea;
}

export interface AlertActivation {
  alertId: string;
}
