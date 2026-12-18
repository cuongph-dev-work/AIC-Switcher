import type {
  AlertKind,
  AssistanceKind,
  DiagnosticCode,
  DiagnosticKey,
  DiagnosticStatus,
  ErrorPayload,
  MissingSampleReason,
  OpsCounter,
  OpsSignedCounter,
  RecoveryState,
  RunReason,
  RunStatus,
  StorageState,
  SwitchKind,
  SwitchReason,
  UsageBucket,
  WakeupRun,
} from "../types";
import { redactSensitiveUiText } from "./messages";

function addThousandsSeparators(digits: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

export function toBigIntOrNull(value: OpsCounter | OpsSignedCounter | null | undefined): bigint | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return BigInt(Math.trunc(value));
  }
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return null;
  }
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

export function formatOpsCounter(value: OpsCounter | OpsSignedCounter | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "—";
    const truncated = Math.trunc(value);
    return truncated < 0
      ? `-${addThousandsSeparators(String(Math.abs(truncated)))}`
      : addThousandsSeparators(String(truncated));
  }
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return "—";
  }
  const negative = trimmed.startsWith("-");
  const digits = (negative ? trimmed.slice(1) : trimmed).replace(/^0+(?=\d)/, "");
  return `${negative && digits !== "0" ? "-" : ""}${addThousandsSeparators(digits || "0")}`;
}

export function formatSignedOpsCounter(value: OpsSignedCounter | null | undefined): string {
  const parsed = toBigIntOrNull(value);
  if (parsed === null) {
    return "—";
  }
  if (parsed > 0n) {
    return `+${addThousandsSeparators(parsed.toString())}`;
  }
  if (parsed < 0n) {
    return `-${addThousandsSeparators((-parsed).toString())}`;
  }
  return "0";
}

export function formatOpsPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `${value.toFixed(1)}%`;
}

export function formatDeltaPp(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  const sign = value > 0 ? "+" : "";
  return `${sign}${value.toFixed(1)} pp`;
}

export function formatDurationMs(value: OpsCounter | null | undefined): string {
  const parsed = toBigIntOrNull(value);
  if (parsed === null) {
    return "—";
  }
  if (parsed < 1000n) {
    return `${parsed.toString()} ms`;
  }
  const seconds = Number(parsed) / 1000;
  if (!Number.isFinite(seconds)) {
    return `${formatOpsCounter(value)} ms`;
  }
  return `${seconds.toFixed(2)} s`;
}

export function formatDataAge(
  observedAtIso: string | null | undefined,
  nowMs = Date.now(),
): { label: string; stale: boolean } {
  if (!observedAtIso) {
    return { label: "Chưa có mẫu", stale: true };
  }
  const observedMs = Date.parse(observedAtIso);
  const safeNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  if (Number.isNaN(observedMs)) {
    return { label: "Không rõ", stale: true };
  }
  const diffSec = Math.max(0, Math.floor((safeNowMs - observedMs) / 1000));
  if (diffSec < 60) {
    return { label: "vừa xong", stale: false };
  }
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) {
    return { label: `${diffMin} phút trước`, stale: diffMin >= 10 };
  }
  const diffHours = Math.floor(diffMin / 60);
  return { label: `${diffHours} giờ trước`, stale: true };
}

export function formatLocalTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  try {
    return new Intl.DateTimeFormat("vi-VN", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      ...(timeZone ? { timeZone } : {}),
    }).format(date);
  } catch {
    return new Intl.DateTimeFormat("vi-VN", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  }
}

export function formatLocalDateTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  try {
    return new Intl.DateTimeFormat("vi-VN", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      ...(timeZone ? { timeZone } : {}),
    }).format(date);
  } catch {
    return new Intl.DateTimeFormat("vi-VN", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  }
}

export function extractLocalDateInZone(iso: string, zone?: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  try {
    return new Intl.DateTimeFormat("en-CA", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      ...(zone ? { timeZone: zone } : {}),
    }).format(date);
  } catch {
    return new Intl.DateTimeFormat("en-CA", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(date);
  }
}

export function getMachineLocalDateString(now = new Date()): string {
  const year = String(now.getFullYear()).padStart(4, "0");
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

export function splitTodayRuns(
  runs: readonly WakeupRun[],
  localDate: string,
  zone?: string,
): { todayRuns: WakeupRun[]; yesterdayRetryableRuns: WakeupRun[] } {
  const todayRuns: WakeupRun[] = [];
  const yesterdayRetryableRuns: WakeupRun[] = [];
  for (const run of runs) {
    const runDate = extractLocalDateInZone(run.dueAt, zone);
    if (runDate && runDate < localDate) {
      if (run.retryable) {
        yesterdayRetryableRuns.push(run);
      }
      continue;
    }
    todayRuns.push(run);
  }
  return { todayRuns, yesterdayRetryableRuns };
}

export type UsageRangePreset = "today" | "24h" | "7d" | "custom";

export function buildUsageRange(
  preset: UsageRangePreset,
  customStartDate?: string,
  customEndDate?: string,
  now = new Date(),
): { from: string; to: string } {
  if (preset === "today") {
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0);
    const toMs = Math.max(now.getTime(), start.getTime() + 1000);
    return { from: start.toISOString(), to: new Date(toMs).toISOString() };
  }
  if (preset === "24h") {
    const start = new Date(now.getTime() - 24 * 3600_000);
    return { from: start.toISOString(), to: now.toISOString() };
  }
  if (preset === "7d") {
    const start = new Date(now.getTime() - 7 * 86_400_000);
    return { from: start.toISOString(), to: now.toISOString() };
  }
  const parseLocalYmd = (raw: string | undefined): [number, number, number] | null => {
    if (!raw) return null;
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw.trim());
    if (!match) return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const check = new Date(year, month - 1, day, 0, 0, 0, 0);
    if (
      check.getFullYear() !== year ||
      check.getMonth() !== month - 1 ||
      check.getDate() !== day
    ) {
      return null;
    }
    return [year, month, day];
  };
  const s = parseLocalYmd(customStartDate);
  const e = parseLocalYmd(customEndDate);
  if (!s || !e) {
    return { from: "invalid", to: "invalid" };
  }
  const fromDate = new Date(s[0], s[1] - 1, s[2], 0, 0, 0, 0);
  // Inclusive end date in machine local timezone converted to UTC half-open [from, to)
  const toDate = new Date(e[0], e[1] - 1, e[2] + 1, 0, 0, 0, 0);
  return { from: fromDate.toISOString(), to: toDate.toISOString() };
}

export function isDailyUtcBucketSeries(
  buckets: ReadonlyArray<Pick<UsageBucket, "start" | "end">>,
  rangeSpanMs?: number,
): boolean {
  if (buckets.length === 0) {
    return false;
  }
  if (
    rangeSpanMs !== undefined &&
    Number.isFinite(rangeSpanMs) &&
    rangeSpanMs > 24 * 3600_000
  ) {
    return true;
  }
  for (const bucket of buckets) {
    const spanMs = Date.parse(bucket.end) - Date.parse(bucket.start);
    if (!Number.isNaN(spanMs) && spanMs >= 20 * 3600_000) {
      return true;
    }
  }
  const firstStartMs = Date.parse(buckets[0].start);
  const lastEndMs = Date.parse(buckets[buckets.length - 1].end);
  if (
    !Number.isNaN(firstStartMs) &&
    !Number.isNaN(lastEndMs) &&
    lastEndMs - firstStartMs > 24 * 3600_000
  ) {
    return true;
  }
  return false;
}

export function formatUtcBucketAxisLabel(
  startIso: string,
  useDailyFormat: boolean,
): string {
  if (useDailyFormat) {
    const date = new Date(startIso);
    if (!Number.isNaN(date.getTime())) {
      const dd = String(date.getUTCDate()).padStart(2, "0");
      const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
      return `${dd}/${mm}`;
    }
  }
  return formatLocalTime(startIso, "UTC");
}

export function createStaleRequestGuard() {
  let latestSeq = 0;
  return {
    next(): number {
      latestSeq += 1;
      return latestSeq;
    },
    isCurrent(seq: number): boolean {
      return seq === latestSeq;
    },
    invalidate(): void {
      latestSeq += 1;
    },
  };
}

export function mapOpsErrorToMessage(err: Pick<ErrorPayload, "code" | "message">): string {
  switch (err.code) {
    case "ERR_VALIDATION":
      return "Kiểm tra dữ liệu đã chọn.";
    case "ERR_UNAUTHORIZED":
      return "Cửa sổ này không được phép.";
    case "ERR_NOT_FOUND":
      return "Mục không còn tồn tại.";
    case "ERR_CONFLICT":
      return "Dữ liệu đã thay đổi hoặc tác vụ đang chạy.";
    case "ERR_INVALID_STATE":
      return "Thao tác không khả dụng.";
    default: {
      const safe = redactSensitiveUiText(err.message).trim();
      return safe || "Đã xảy ra lỗi vận hành.";
    }
  }
}

export function formatSlotLabel(
  accountId: string | null | undefined,
  slotNamesById: ReadonlyMap<string, string>,
): string {
  if (!accountId) return "—";
  return slotNamesById.get(accountId) ?? "Slot đã xóa";
}

export const DAY_SHORT_LABELS: Readonly<Record<number, string>> = {
  1: "T2",
  2: "T3",
  3: "T4",
  4: "T5",
  5: "T6",
  6: "T7",
  7: "CN",
};

export function formatDaysLabel(days: readonly number[]): string {
  return [...days]
    .sort((a, b) => a - b)
    .map((d) => DAY_SHORT_LABELS[d] ?? `T${d}`)
    .join(", ");
}

export function formatRecoveryLabel(state: RecoveryState): string {
  switch (state) {
    case "idle":
      return "Bình thường";
    case "checking":
      return "Đang kiểm tra phục hồi";
    case "restored":
      return "Đã phục hồi";
    case "degraded":
      return "Suy giảm";
  }
}

export function formatStorageLabel(state: StorageState): string {
  switch (state) {
    case "ok":
      return "Đầy đủ";
    case "partial":
      return "Thiếu một phần mẫu";
    case "unavailable":
      return "Kho telemetry không khả dụng";
  }
}

export function formatRunStatusLabel(status: RunStatus): string {
  switch (status) {
    case "queued":
      return "Đang chờ";
    case "checking":
      return "Đang kiểm tra điều kiện";
    case "sending":
      return "Đang gửi đánh thức";
    case "verifying":
      return "Đang xác nhận quota";
    case "confirmed":
      return "Đã xác nhận cửa sổ mới";
    case "skipped":
      return "Đã bỏ qua";
    case "failed":
      return "Thất bại";
    case "unconfirmed":
      return "Chưa xác nhận được, kiểm tra quota";
  }
}

export function formatRunReasonLabel(reason: RunReason | null): string {
  if (!reason) return "";
  switch (reason) {
    case "recovery":
      return "Hệ thống đang phục hồi";
    case "serving":
      return "Slot đang phục vụ chính";
    case "paused":
      return "Slot đang tắt khỏi pool";
    case "login":
      return "Slot cần đăng nhập lại";
    case "locked":
      return "Slot đang bật Weekly Lock";
    case "cooldown":
      return "Slot đang cooldown";
    case "removed":
      return "Slot hoặc lịch đã bị xóa";
    case "changed":
      return "Lịch đã được cập nhật";
    case "exhausted":
      return "Quota tuần đã cạn";
    case "active":
      return "Cửa sổ 5 giờ đã mở sẵn";
    case "unknown":
      return "Chưa rõ trạng thái quota";
    case "busy":
      return "Đang có tác vụ Prime khác chạy";
    case "missed":
      return "Quá giờ hẹn (không chạy bù)";
    case "expired":
      return "Đã quá hạn thử lại (5 phút)";
    case "interrupted":
      return "Bị gián đoạn kết nối/sleep";
    case "preflight":
      return "Lỗi trước khi gửi yêu cầu";
    case "http":
      return "Lỗi từ nhà cung cấp (HTTP)";
  }
}

export function formatAlertCopy(
  kind: AlertKind,
  slotLabel?: string | null,
): { title: string; actionLabel: string } {
  const slotSuffix = slotLabel ? ` (${slotLabel})` : "";
  switch (kind) {
    case "login":
      return {
        title: `Tài khoản cần đăng nhập lại${slotSuffix}`,
        actionLabel: "Đăng nhập lại",
      };
    case "recovery":
      return {
        title: "Phục hồi proxy hoặc quota bị suy giảm",
        actionLabel: "Chẩn đoán",
      };
    case "wake_failed":
      return {
        title: `Lượt đánh thức thất bại${slotSuffix}`,
        actionLabel: "Thử lại / Chi tiết",
      };
    case "wake_unknown":
      return {
        title: `Lượt đánh thức chưa xác nhận${slotSuffix}`,
        actionLabel: "Xem chi tiết",
      };
    case "pool_empty":
      return {
        title: "Có slot bật nhưng không có slot sẵn sàng trong pool",
        actionLabel: "Mở Codex",
      };
  }
}

export function formatDiagnosticKeyLabel(key: DiagnosticKey): string {
  switch (key) {
    case "cli":
      return "1. Codex CLI";
    case "profile":
      return "2. Hồ sơ đăng nhập";
    case "proxy":
      return "3. Local Codex Proxy";
    case "models":
      return "4. Danh sách model (/v1/models)";
    case "client":
      return "5. Kết nối client ngoài (kiểm tra thủ công)";
  }
}

export function formatDiagnosticStatusLabel(status: DiagnosticStatus): string {
  switch (status) {
    case "pass":
      return "Đạt";
    case "fail":
      return "Lỗi";
    case "skipped":
      return "Bỏ qua";
    case "manual":
      return "Cần kiểm tra tay";
  }
}

export function formatDiagnosticCodeGuidance(
  key: DiagnosticKey,
  status: DiagnosticStatus,
  code: DiagnosticCode | null,
  platformOs: "windows" | "macos" = "windows",
): string {
  if (key === "client" || status === "manual") {
    return "Mở Synara hoặc IDE client của bạn để xác nhận endpoint và model thực tế; công cụ không tự nhận client đã kết nối.";
  }
  if (status === "pass") {
    return "Kiểm tra đạt.";
  }
  if (!code) {
    return status === "skipped" ? "Bỏ qua do bước trước chưa đạt." : "Không rõ mã lỗi.";
  }
  switch (code) {
    case "missing":
      return key === "cli"
        ? "Chưa tìm thấy Codex CLI. Kiểm tra đường dẫn trong Settings hoặc dùng hộp Ask AI để xem hướng dẫn cài."
        : "Thiếu hồ sơ đăng nhập Codex. Hãy đăng nhập hoặc import ~/.codex.";
    case "invalid":
      return platformOs === "macos" && key === "profile"
        ? "Hồ sơ không hợp lệ, bị chặn vì là symlink hoặc sai quyền; hãy tạo/đăng nhập lại slot tương ứng."
        : "Hồ sơ hoặc cấu hình không hợp lệ; hãy đăng nhập lại slot tương ứng.";
    case "stopped":
      return "Local Codex Proxy đang dừng. Hãy nhấn Start proxy hoặc bật auto-start.";
    case "occupied":
      return "Cổng loopback hiện đang bị tiến trình khác chiếm giữ; hãy đổi cổng trong Settings.";
    case "unauthorized":
      return platformOs === "macos"
        ? "Apple Keychain bị khóa, bị từ chối quyền hoặc Proxy API Key không khớp; mở khóa Keychain hoặc xoay khóa rồi thử lại."
        : "Proxy API Key không khớp hoặc chưa được nạp; thử xoay khóa hoặc kiểm tra lại client.";
    case "timeout":
      return "Quá thời gian phản hồi trên loopback; kiểm tra tải hệ thống hoặc tiến trình treo.";
    case "unreachable":
      return "Không kết nối được tới Local Proxy loopback.";
  }
}

export function formatAssistanceKindLabel(kind: AssistanceKind): string {
  switch (kind) {
    case "install":
      return "Cài đặt Codex CLI";
    case "import":
      return "Import ~/.codex cô lập";
    case "provider":
      return "Cấu hình Provider Local";
    case "synara":
      return "Cấu hình Synara Client";
    case "troubleshoot":
      return "Gỡ lỗi kèm báo cáo bước";
    case "report":
      return "Chỉ xuất báo cáo chẩn đoán";
  }
}

export function formatSwitchKindLabel(kind: SwitchKind): string {
  switch (kind) {
    case "serving":
      return "Đổi serving";
    case "session":
      return "Đổi thực tế cùng phiên";
  }
}

export function formatSwitchReasonLabel(reason: SwitchReason): string {
  switch (reason) {
    case "quota_threshold":
      return "Đạt ngưỡng quota";
    case "rate_limit_429":
      return "Giới hạn 429";
    case "upstream_5xx":
      return "Lỗi upstream 5xx";
    case "auth_401":
      return "Lỗi xác thực 401";
    case "weekly_lock":
      return "Khóa ngưỡng tuần";
    case "network_error":
      return "Lỗi mạng";
    case "queue_reordered":
      return "Đổi thứ tự hàng đợi";
    case "pool_disabled":
      return "Tắt khỏi pool";
    case "account_removed":
      return "Xóa tài khoản";
    case "observed":
      return "Quan sát đổi slot";
  }
}

export function formatMissingSampleReason(reason: MissingSampleReason | null): string {
  if (!reason) return "";
  switch (reason) {
    case "serving_only":
      return "Sự kiện đổi serving (chưa có cặp request thành công liên tiếp cùng phiên và model để so sánh trước/sau).";
    case "missing_usage":
      return "Thiếu dữ liệu token đã xác nhận trên một trong hai mẫu để tính chênh lệch uncached hoặc cache hit.";
    case "missing_sample":
      return "Thiếu mẫu request hoặc quota gần mốc chuyển (hoặc mẫu đã hết hạn/bị dọn).";
  }
}
