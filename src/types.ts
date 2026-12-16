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
  | "ERR_UNSUPPORTED_MEDIA_TYPE";

export type PrimeNowKind = "success" | "info" | "error";

export type LoginStatus = "success" | "cancelled" | "error";

export type AppTab = "codex" | "antigravity" | "settings";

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

export interface ProxyConfig {
  bindHost: string;
  port: number;
  maxBodyBytes: number;
  failoverRemainingPct: FailoverThreshold;
  keyPrefix: string;
  keyLast4: string;
}

export interface ProxyStatus {
  state: ProxyServerState;
  baseUrl: string;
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
  tab: AppTab;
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
  initialTab?: AppTab;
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
