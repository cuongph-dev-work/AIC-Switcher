use crate::models::{
    extract_semver_string, is_version_outdated, AccountState, AntigravityBucketGroup,
    AntigravityBucketGroupId, AppEventSink, ErrorCode, ErrorPayload, FailoverReason, QuotaInfo,
    QuotaWindow, StoredCodexAccount, ToolId,
};
use crate::redact::redact_and_truncate;
use crate::refresh::{
    read_codex_auth_info, run_isolated_refresh, IsolatedRefreshJob, IsolatedRefreshStatus,
    RefreshReason, TOKEN_PRE_EXPIRY_SKEW_SECS,
};
use crate::runtime::{
    apply_codex_upstream_headers, build_no_redirect_http_client, emit_snapshot_and_tray,
    parse_retry_after_secs, read_response_bytes_bounded, resolve_codex_config_dir,
    sync_serving_account, upsert_antigravity_account, AppLocks, CodexForwardHeaders,
    ProxyRuntimeState,
};
use crate::platform::{
    cli::{self, AgyAction},
    filesystem::ensure_private_dir,
    process::{kill_process_tree, ProcessHandle},
    vault::{
        cred_delete_antigravity, cred_read_antigravity, cred_write_antigravity,
        save_agy_cred_dpapi, WinCredentialRecord,
    },
    CLI_SLOW_TIMEOUT,
};
use crate::store::Store;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) mod coordination;

// Note: MSG11 and MSG18 error strings live in ui.md §5; keep constants concise here if not in models.rs.
const ERR_MSG_CLI_MISSING: &str =
    "Không tìm thấy CLI thực thi hợp lệ. Vui lòng kiểm tra đường dẫn trong Settings.";
const ERR_MSG_AGY_BUSY: &str =
    "Đang có thao tác đăng nhập hoặc swap Antigravity khác đang thực thi, vui lòng đợi hoàn tất.";
const ERR_MSG_REFRESH_BUSY: &str =
    "Đang có thao tác làm mới quota thủ công khác cho công cụ này, vui lòng đợi hoàn tất.";

const CODEX_FIVE_HOUR_SECS: i64 = 18_000;
const CODEX_ROLLING_TOLERANCE_SECS: i64 = 90;
const MAX_QUOTA_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_QUOTA_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_NPM_REGISTRY_BYTES: usize = 512 * 1024;
const CODEX_VERSION_CHECK_INTERVAL_HOURS: i64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaTrigger {
    Startup,
    Timer,
    Manual,
    AccountAdded,
    PrimeConfirm,
    Recovery,
    ScheduledPrime,
}

#[derive(Clone, Debug)]
pub struct WorkerQuotaTickPayload {
    pub tool_id: Option<ToolId>,
    pub account_id: Option<String>,
    pub trigger: QuotaTrigger,
    pub force: bool,
    pub discover_models: bool,
}

#[derive(Clone, Debug)]
pub enum SingleRefreshStatus {
    Success,
    SessionLost,
    TemporaryError(ErrorPayload),
}

pub trait AgyCliBackend: Send + Sync {
    fn login_status(&self, binary_path: &Path) -> Result<Option<String>, ErrorPayload>;
    fn usage_json(&self, binary_path: &Path) -> Result<Value, ErrorPayload>;
    fn logout(&self, binary_path: &Path) -> Result<(), ErrorPayload>;
    fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload>;
    fn cred_write(&self, record: &WinCredentialRecord) -> Result<(), ErrorPayload>;
    fn cred_delete(&self) -> Result<(), ErrorPayload>;
}

#[derive(Default)]
pub struct RealAgyCliBackend;

impl AgyCliBackend for RealAgyCliBackend {
    fn login_status(&self, binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
        let out = cli::run_agy_action(binary_path, AgyAction::LoginStatus, CLI_SLOW_TIMEOUT)?;
        if !out.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        Ok(parse_agy_login_status_email(&stdout, &stderr))
    }

    fn usage_json(&self, binary_path: &Path) -> Result<Value, ErrorPayload> {
        let out = cli::run_agy_action(binary_path, AgyAction::UsageJson, CLI_SLOW_TIMEOUT)?;
        if !out.status.success() {
            let err_txt = String::from_utf8_lossy(&out.stderr);
            return Err(ErrorPayload::new(
                ErrorCode::ErrUpstream,
                redact_and_truncate(&format!("agy usage failed: {err_txt}"), 200),
            ));
        }
        serde_json::from_slice::<Value>(&out.stdout).map_err(|_| {
            ErrorPayload::new(ErrorCode::ErrUpstream, "Invalid JSON from agy usage")
        })
    }

    fn logout(&self, binary_path: &Path) -> Result<(), ErrorPayload> {
        let out = cli::run_agy_action(binary_path, AgyAction::Logout, CLI_SLOW_TIMEOUT)?;
        if !out.status.success() {
            let err_txt = String::from_utf8_lossy(&out.stderr);
            return Err(ErrorPayload::new(
                ErrorCode::ErrUpstream,
                redact_and_truncate(&format!("agy logout failed: {err_txt}"), 200),
            ));
        }
        Ok(())
    }

    fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
        cred_read_antigravity()
    }

    fn cred_write(&self, record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
        cred_write_antigravity(record)
    }

    fn cred_delete(&self) -> Result<(), ErrorPayload> {
        cred_delete_antigravity()
    }
}

struct AtomicFlagGuard<'a>(&'a AtomicBool);

impl<'a> Drop for AtomicFlagGuard<'a> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn try_acquire_manual_flag(flag: &AtomicBool) -> Option<AtomicFlagGuard<'_>> {
    if flag
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        Some(AtomicFlagGuard(flag))
    } else {
        None
    }
}

fn try_acquire_auto_flag<'a>(
    manual_flag: &'a AtomicBool,
    auto_flag: &'a AtomicBool,
) -> Option<AtomicFlagGuard<'a>> {
    if manual_flag.load(Ordering::Acquire) {
        return None;
    }
    if auto_flag
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }
    let guard = AtomicFlagGuard(auto_flag);
    if manual_flag.load(Ordering::Acquire) {
        drop(guard);
        return None;
    }
    Some(guard)
}

pub fn parse_agy_login_status_email(stdout: &str, stderr: &str) -> Option<String> {
    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Signed in as ") {
            let email_part = rest
                .split(" (")
                .next()
                .unwrap_or(rest)
                .trim_end_matches('.')
                .trim()
                .to_ascii_lowercase();
            if email_part.contains('@') && !email_part.is_empty() {
                return Some(email_part);
            }
        }
    }
    None
}

fn pretty_plan(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("free") {
        return None;
    }
    let mut chars = trimmed.chars();
    let first = chars.next()?.to_uppercase().collect::<String>();
    Some(format!("{first}{}", chars.as_str().to_ascii_lowercase()))
}

fn unix_to_rfc3339(epoch: i64) -> Option<String> {
    DateTime::from_timestamp(epoch, 0).map(|dt| dt.to_rfc3339())
}

pub fn parse_codex_wham_email(val: &Value) -> Option<String> {
    crate::models::normalize_optional_email(val.get("email").and_then(Value::as_str))
}

pub fn compute_codex_prime_available(five_hour: &QuotaWindow, now: DateTime<Utc>) -> bool {
    if five_hour.remaining_pct == Some(100.0) {
        return true;
    }
    let Some(ref reset_str) = five_hour.reset_at else {
        return true;
    };
    let Ok(reset_dt) = DateTime::parse_from_rfc3339(reset_str) else {
        return false;
    };
    let reset_ts = reset_dt.timestamp();
    let now_ts = now.timestamp();
    reset_ts <= now_ts + CODEX_ROLLING_TOLERANCE_SECS
        || (reset_ts - (now_ts + CODEX_FIVE_HOUR_SECS)).abs() <= CODEX_ROLLING_TOLERANCE_SECS
}

pub fn parse_codex_wham_usage(val: &Value, now: DateTime<Utc>) -> Result<QuotaInfo, ErrorPayload> {
    let rate_limit = val
        .get("rate_limit")
        .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrUpstream, "Codex usage missing rate_limit"))?;

    let mut five_hour = QuotaWindow {
        label: "5-hour left".to_string(),
        remaining_pct: None,
        reset_at: None,
    };
    let mut weekly = QuotaWindow {
        label: "Weekly left".to_string(),
        remaining_pct: None,
        reset_at: None,
    };

    for key in ["primary_window", "secondary_window"] {
        let Some(win) = rate_limit.get(key) else {
            continue;
        };
        if win.is_null() {
            continue;
        }
        let used_pct = win.get("used_percent").and_then(Value::as_f64);
        let remaining_pct = used_pct.map(|u| (100.0 - u).clamp(0.0, 100.0));
        let reset_at = win
            .get("reset_at")
            .and_then(Value::as_i64)
            .and_then(unix_to_rfc3339);
        let window_secs = win
            .get("limit_window_seconds")
            .and_then(Value::as_i64)
            .unwrap_or(0);

        if window_secs >= 86_400 {
            weekly.remaining_pct = remaining_pct;
            weekly.reset_at = reset_at;
        } else {
            five_hour.remaining_pct = remaining_pct;
            five_hour.reset_at = reset_at;
        }
    }

    if five_hour.remaining_pct.is_none() && weekly.remaining_pct.is_none() {
        return Err(ErrorPayload::new(
            ErrorCode::ErrUpstream,
            "Codex rate_limit windows are empty",
        ));
    }

    let plan = val
        .get("plan_type")
        .and_then(Value::as_str)
        .and_then(pretty_plan);

    let reset_credits_available = val
        .pointer("/rate_limit_reset_credits/available_count")
        .and_then(Value::as_u64)
        .map(|v| v.min(u32::MAX as u64) as u32);

    let prime_available = Some(compute_codex_prime_available(&five_hour, now));

    Ok(QuotaInfo {
        five_hour,
        weekly,
        antigravity_buckets: None,
        plan,
        reset_credits_available,
        prime_available,
        rate_limited_until: None,
        updated_at: Some(now.to_rfc3339()),
        error: None,
    })
}

fn summarize_agy_subtitle(desc: &str) -> String {
    let trimmed = desc.trim();
    let stripped = trimmed
        .strip_prefix("Models:")
        .or_else(|| trimmed.strip_prefix("Includes"))
        .unwrap_or(trimmed)
        .trim();
    stripped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn pick_worst_window(current: QuotaWindow, candidate: QuotaWindow) -> QuotaWindow {
    match (current.remaining_pct, candidate.remaining_pct) {
        (None, _) => candidate,
        (_, None) => current,
        (Some(cur), Some(cand)) => {
            if cand < cur {
                candidate
            } else if (cand - cur).abs() < f64::EPSILON {
                let cur_dt = cur_reset_epoch(&current);
                let cand_dt = cur_reset_epoch(&candidate);
                match (cur_dt, cand_dt) {
                    (Some(a), Some(b)) if b < a => candidate,
                    (None, Some(_)) => candidate,
                    _ => current,
                }
            } else {
                current
            }
        }
    }
}

fn cur_reset_epoch(w: &QuotaWindow) -> Option<i64> {
    w.reset_at
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp())
}

pub fn rollup_agy_buckets(groups: &[AntigravityBucketGroup]) -> (QuotaWindow, QuotaWindow) {
    let mut five_hour = QuotaWindow {
        label: "5-hour left".to_string(),
        remaining_pct: None,
        reset_at: None,
    };
    let mut weekly = QuotaWindow {
        label: "Weekly left".to_string(),
        remaining_pct: None,
        reset_at: None,
    };
    for grp in groups {
        five_hour = pick_worst_window(five_hour, grp.five_hour.clone());
        weekly = pick_worst_window(weekly, grp.weekly.clone());
    }
    (five_hour, weekly)
}

pub fn parse_agy_usage_json(val: &Value, now: DateTime<Utc>) -> Result<QuotaInfo, ErrorPayload> {
    let groups_val = val
        .pointer("/command/data/groups")
        .or_else(|| val.pointer("/data/groups"))
        .or_else(|| val.get("groups"))
        .and_then(Value::as_array)
        .ok_or_else(|| ErrorPayload::new(ErrorCode::ErrUpstream, "agy usage missing groups"))?;

    let mut parsed_groups = Vec::new();
    for item in groups_val {
        let raw_name = item
            .get("name")
            .or_else(|| item.get("title"))
            .or_else(|| item.get("label"))
            .or_else(|| item.get("group"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let lower_name = raw_name.to_ascii_lowercase();
        let (group_id, title) = if lower_name.contains("gemini") {
            (AntigravityBucketGroupId::Gemini, "Gemini models".to_string())
        } else if lower_name.contains("claude") || lower_name.contains("gpt") {
            (AntigravityBucketGroupId::ClaudeGpt, "Claude & GPT".to_string())
        } else {
            continue;
        };

        let subtitle = item
            .get("description")
            .or_else(|| item.get("subtitle"))
            .and_then(Value::as_str)
            .map(summarize_agy_subtitle)
            .unwrap_or_default();

        let mut five_hour = QuotaWindow {
            label: "5-hour left".to_string(),
            remaining_pct: None,
            reset_at: None,
        };
        let mut weekly = QuotaWindow {
            label: "Weekly left".to_string(),
            remaining_pct: None,
            reset_at: None,
        };

        if let Some(buckets) = item.get("buckets").and_then(Value::as_array) {
            for b in buckets {
                let win_kind = b
                    .get("window")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let pct = b
                    .get("remaining_fraction")
                    .or_else(|| b.get("remainingFraction"))
                    .and_then(Value::as_f64)
                    .map(|f| (f * 100.0).clamp(0.0, 100.0));
                let reset_at = b
                    .get("reset_time")
                    .or_else(|| b.get("resetTime"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);

                let candidate = QuotaWindow {
                    label: if win_kind == "weekly" || win_kind == "7d" {
                        "Weekly left".to_string()
                    } else {
                        "5-hour left".to_string()
                    },
                    remaining_pct: pct,
                    reset_at,
                };
                if win_kind == "weekly" || win_kind == "7d" {
                    weekly = pick_worst_window(weekly, candidate);
                } else if win_kind == "5h" || win_kind == "five_hour" || win_kind == "5_hour" {
                    five_hour = pick_worst_window(five_hour, candidate);
                }
            }
        }

        parsed_groups.push(AntigravityBucketGroup {
            group: group_id,
            title,
            subtitle,
            five_hour,
            weekly,
        });
    }

    let (five_hour, weekly) = rollup_agy_buckets(&parsed_groups);
    let plan = val
        .pointer("/command/data/plan")
        .or_else(|| val.pointer("/data/plan"))
        .or_else(|| val.get("plan"))
        .and_then(Value::as_str)
        .and_then(pretty_plan);

    Ok(QuotaInfo {
        five_hour,
        weekly,
        antigravity_buckets: Some(parsed_groups),
        plan,
        reset_credits_available: None,
        prime_available: None,
        rate_limited_until: None,
        updated_at: Some(now.to_rfc3339()),
        error: None,
    })
}

fn filter_window_preserve_on_error(window: &QuotaWindow, now: DateTime<Utc>) -> QuotaWindow {
    let keep = match window.reset_at.as_deref() {
        None => true,
        Some(ts) => DateTime::parse_from_rfc3339(ts).is_ok_and(|dt| dt > now),
    };
    if keep {
        window.clone()
    } else {
        QuotaWindow {
            label: window.label.clone(),
            remaining_pct: None,
            reset_at: None,
        }
    }
}

pub fn preserve_quota_on_error(
    existing: Option<&QuotaInfo>,
    error_message: &str,
    rate_limited_until: Option<String>,
    now: DateTime<Utc>,
    is_antigravity: bool,
) -> QuotaInfo {
    let mut base = existing.cloned().unwrap_or_default();
    if is_antigravity {
        if let Some(ref mut buckets) = base.antigravity_buckets {
            for b in buckets.iter_mut() {
                b.five_hour = filter_window_preserve_on_error(&b.five_hour, now);
                b.weekly = filter_window_preserve_on_error(&b.weekly, now);
            }
            let (five, week) = rollup_agy_buckets(buckets);
            base.five_hour = five;
            base.weekly = week;
        } else {
            base.five_hour = filter_window_preserve_on_error(&base.five_hour, now);
            base.weekly = filter_window_preserve_on_error(&base.weekly, now);
        }
    } else {
        base.five_hour = filter_window_preserve_on_error(&base.five_hour, now);
        base.weekly = filter_window_preserve_on_error(&base.weekly, now);
    }
    base.prime_available = None;
    base.rate_limited_until = rate_limited_until;
    base.error = Some(redact_and_truncate(error_message, 240));
    base
}

pub async fn fetch_codex_latest_version(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_response_bytes_bounded(resp, MAX_NPM_REGISTRY_BYTES)
        .await
        .ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.get("version")
        .and_then(Value::as_str)
        .and_then(extract_semver_string)
}

fn should_check_codex_version(
    trigger: QuotaTrigger,
    codex_setup: &crate::models::CliSetupInfo,
    now: DateTime<Utc>,
) -> bool {
    if !codex_setup.detected {
        return false;
    }
    match trigger {
        QuotaTrigger::Startup => true,
        QuotaTrigger::Timer => codex_setup
            .version_checked_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .is_none_or(|dt| {
                now.signed_duration_since(dt.with_timezone(&Utc))
                    >= ChronoDuration::hours(CODEX_VERSION_CHECK_INTERVAL_HOURS)
            }),
        QuotaTrigger::Manual | QuotaTrigger::AccountAdded | QuotaTrigger::PrimeConfirm | QuotaTrigger::Recovery | QuotaTrigger::ScheduledPrime => false,
    }
}

struct EphemeralCodexHomeGuard(PathBuf);

impl Drop for EphemeralCodexHomeGuard {
    fn drop(&mut self) {
        let _ = crate::platform::filesystem::safe_remove_dir_tree(&self.0);
    }
}

pub fn discover_codex_models_sync(binary_path: &Path) -> Option<Vec<String>> {
    discover_codex_models_with_timeout(binary_path, Duration::from_secs(5))
}

fn discover_codex_models_with_timeout(binary_path: &Path, timeout: Duration) -> Option<Vec<String>> {
    // Isolate app-server state/SQLite metadata in an ephemeral CODEX_HOME so `~/.codex` is untouched.
    let temp_home = std::env::temp_dir().join(format!("aisw-codex-disc-{}", uuid::Uuid::new_v4()));
    ensure_private_dir(&temp_home).ok()?;
    let _temp_guard = EphemeralCodexHomeGuard(temp_home.clone());
    cli::prepare_isolated_codex_config(None, &temp_home).ok()?;

    let mut child = cli::spawn_codex_app_server(binary_path, Some(&temp_home)).ok()?;
    let mut job = ProcessHandle::attach(&child);

    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        kill_process_tree(&mut child, job.as_ref());
        job.take();
        return None;
    };

    let init_msg = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "clientInfo": {
                "name": "ai-switcher",
                "title": "AI Switcher",
                "version": env!("CARGO_PKG_VERSION")
            },
            "capabilities": {}
        }
    });
    if writeln!(stdin, "{init_msg}").is_err() || stdin.flush().is_err() {
        drop(stdin);
        kill_process_tree(&mut child, job.as_ref());
        job.take();
        return None;
    }

    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<String>>(1);
    std::thread::spawn(move || {
        // Keep `stdin` alive in this thread until `model/list` succeeds or the child exits.
        let reader = BufReader::new(stdout);
        let mut list_requested = false;
        for line in reader.lines().map_while(Result::ok) {
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            match val.get("id").and_then(Value::as_i64) {
                Some(1) if !list_requested => {
                    if val.get("error").is_some_and(|e| !e.is_null()) {
                        return;
                    }
                    list_requested = true;
                    let initialized_msg = json!({
                        "jsonrpc": "2.0",
                        "method": "initialized",
                        "params": {}
                    });
                    let list_msg = json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "model/list",
                        "params": { "limit": 100 }
                    });
                    if writeln!(stdin, "{initialized_msg}").is_err()
                        || writeln!(stdin, "{list_msg}").is_err()
                        || stdin.flush().is_err()
                    {
                        return;
                    }
                }
                Some(2) => {
                    if val.get("error").is_some_and(|e| !e.is_null()) {
                        return;
                    }
                    let models: Vec<String> = val
                        .pointer("/result/data")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter(|m| !m.get("hidden").and_then(Value::as_bool).unwrap_or(false))
                        .filter_map(|m| m.get("id").or_else(|| m.get("model")).and_then(Value::as_str))
                        .map(ToString::to_string)
                        .collect();
                    let _ = tx.send(models);
                    return;
                }
                _ => {}
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut result = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(models) => {
                result = Some(models);
                break;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    kill_process_tree(&mut child, job.as_ref());
    job.take();
    result.filter(|m| !m.is_empty())
}

#[derive(Clone)]
enum CodexFetchOutcome {
    Ok {
        quota: Box<QuotaInfo>,
        email: Option<String>,
    },
    NeedsLogin,
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },
    TransientError {
        message: String,
        set_cooldown: bool,
        retryable: bool,
    },
}

impl std::fmt::Debug for CodexFetchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ok { quota, email } => f
                .debug_struct("Ok")
                .field("quota", quota)
                .field("email", &email.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::NeedsLogin => f.write_str("NeedsLogin"),
            Self::RateLimited {
                retry_after_secs,
                message,
            } => f
                .debug_struct("RateLimited")
                .field("retry_after_secs", retry_after_secs)
                .field("message", message)
                .finish(),
            Self::TransientError {
                message,
                set_cooldown,
                retryable,
            } => f
                .debug_struct("TransientError")
                .field("message", message)
                .field("set_cooldown", set_cooldown)
                .field("retryable", retryable)
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
struct AgySignedInOutcome {
    email: String,
    captured_cred: Option<WinCredentialRecord>,
    cred_failed_or_empty: bool,
    quota: Result<QuotaInfo, ErrorPayload>,
}

#[derive(Clone, Debug)]
enum AgyFetchOutcome {
    NotSignedIn,
    SignedIn(Box<AgySignedInOutcome>),
    CliError(ErrorPayload),
}

struct CodexQuotaCtx<'a> {
    client: &'a reqwest::Client,
    store: &'a Store,
    runtime: &'a ProxyRuntimeState,
    locks: &'a AppLocks,
    sink: &'a dyn AppEventSink,
}

async fn fetch_single_codex_quota(
    ctx: &CodexQuotaCtx<'_>,
    account: &StoredCodexAccount,
    config_dir: &Path,
    auto_refresh_enabled: bool,
    trigger: QuotaTrigger,
) -> CodexFetchOutcome {
    let CodexQuotaCtx {
        client,
        store,
        runtime,
        locks,
        sink,
    } = *ctx;
    let now = Utc::now();
    if matches!(
        trigger,
        QuotaTrigger::Startup | QuotaTrigger::Timer | QuotaTrigger::Recovery | QuotaTrigger::ScheduledPrime
    ) && !account.is_default
        && auto_refresh_enabled
    {
        let dir_pre = config_dir.to_path_buf();
        if let Some(info) = tokio::task::spawn_blocking(move || read_codex_auth_info(&dir_pre))
            .await
            .ok()
            .flatten()
        {
            if info
                .jwt_exp
                .is_some_and(|exp| exp <= now.timestamp() + TOKEN_PRE_EXPIRY_SKEW_SECS)
            {
                let res = run_isolated_refresh(
                    store,
                    runtime,
                    locks,
                    sink,
                    IsolatedRefreshJob {
                        account_id: account.id.clone(),
                        config_dir: config_dir.to_path_buf(),
                        is_default: account.is_default,
                        reason: RefreshReason::PreExpiry,
                        known_last_refresh: info.last_refresh.clone(),
                    },
                )
                .await;
                match res.status {
                    IsolatedRefreshStatus::NeedsLogin => return CodexFetchOutcome::NeedsLogin,
                    IsolatedRefreshStatus::TransientError => {
                        return CodexFetchOutcome::TransientError {
                            message: "OAuth refresh failed temporarily".to_string(),
                            set_cooldown: true,
                            retryable: false,
                        };
                    }
                    _ => {}
                }
            }
        }
    }

    let mut retried_401 = false;
    loop {
        let dir_read = config_dir.to_path_buf();
        let Some(auth) = tokio::task::spawn_blocking(move || read_codex_auth_info(&dir_read))
            .await
            .ok()
            .flatten()
        else {
            return CodexFetchOutcome::NeedsLogin;
        };
        let Some(access_token) = auth.access_token.clone() else {
            return CodexFetchOutcome::NeedsLogin;
        };

        let req = apply_codex_upstream_headers(
            client.get(&runtime.endpoints.wham_usage_url),
            &access_token,
            "application/json",
            auth.account_id.as_deref(),
            CodexForwardHeaders::default(),
        );

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return CodexFetchOutcome::TransientError {
                    message: format!("Network error: {e}"),
                    set_cooldown: false,
                    retryable: e.is_timeout() || e.is_connect(),
                };
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            if !account.is_default && auto_refresh_enabled && !retried_401 {
                retried_401 = true;
                let res = run_isolated_refresh(
                    store,
                    runtime,
                    locks,
                    sink,
                    IsolatedRefreshJob {
                        account_id: account.id.clone(),
                        config_dir: config_dir.to_path_buf(),
                        is_default: account.is_default,
                        reason: RefreshReason::Reactive401,
                        known_last_refresh: auth.last_refresh.clone(),
                    },
                )
                .await;
                match res.status {
                    IsolatedRefreshStatus::Refreshed | IsolatedRefreshStatus::AlreadyFresh => {
                        continue;
                    }
                    IsolatedRefreshStatus::NeedsLogin | IsolatedRefreshStatus::SkippedDefault => {
                        return CodexFetchOutcome::NeedsLogin;
                    }
                    IsolatedRefreshStatus::TransientError => {
                        return CodexFetchOutcome::TransientError {
                            message: "OAuth refresh failed temporarily".to_string(),
                            set_cooldown: true,
                            retryable: false,
                        };
                    }
                }
            }
            return CodexFetchOutcome::NeedsLogin;
        }

        if status == reqwest::StatusCode::FORBIDDEN {
            return CodexFetchOutcome::NeedsLogin;
        }

        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let secs = parse_retry_after_secs(resp.headers());
            return CodexFetchOutcome::RateLimited {
                retry_after_secs: secs,
                message: format!("Rate limited (429), retry in {secs}s"),
            };
        }

        if !status.is_success() {
            let body_txt = match read_response_bytes_bounded(resp, MAX_QUOTA_ERROR_BODY_BYTES).await
            {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => format!("<{}>", e.message),
            };
            return CodexFetchOutcome::TransientError {
                message: format!("HTTP {}: {}", status.as_u16(), body_txt),
                set_cooldown: false,
                retryable: status.is_server_error(),
            };
        }

        let body_bytes = match crate::runtime::read_response_bytes_bounded_retryable(
            resp,
            MAX_QUOTA_RESPONSE_BYTES,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                return CodexFetchOutcome::TransientError {
                    message: format!("Failed reading usage body: {}", e.error.message),
                    set_cooldown: false,
                    retryable: e.retryable,
                };
            }
        };
        let Ok(val) = serde_json::from_slice::<Value>(&body_bytes) else {
            return CodexFetchOutcome::TransientError {
                message: "Invalid Codex usage JSON".to_string(),
                set_cooldown: false,
                retryable: false,
            };
        };

        let mut quota = match parse_codex_wham_usage(&val, Utc::now()) {
            Ok(q) => q,
            Err(e) => {
                return CodexFetchOutcome::TransientError {
                    message: e.message,
                    set_cooldown: false,
                    retryable: false,
                };
            }
        };

        // Optional rate-limit-reset-credits lookup
        let credits_req = apply_codex_upstream_headers(
            client.get(&runtime.endpoints.wham_reset_credits_url),
            &access_token,
            "application/json",
            auth.account_id.as_deref(),
            CodexForwardHeaders::default(),
        );
        if let Ok(credits_resp) = credits_req.send().await {
            if credits_resp.status().is_success() {
                if let Ok(c_bytes) =
                    read_response_bytes_bounded(credits_resp, MAX_QUOTA_RESPONSE_BYTES).await
                {
                    if let Ok(c_val) = serde_json::from_slice::<Value>(&c_bytes) {
                        if let Some(avail) = c_val
                            .get("available_count")
                            .and_then(Value::as_u64)
                            .map(|n| n.min(u32::MAX as u64) as u32)
                        {
                            quota.reset_credits_available = Some(avail);
                        } else if let Some(arr) = c_val.get("credits").and_then(Value::as_array) {
                            let count =
                                arr.iter()
                                    .filter(|c| {
                                        c.get("status").and_then(Value::as_str) == Some("available")
                                    })
                                    .count()
                                    .min(u32::MAX as usize) as u32;
                            quota.reset_credits_available = Some(count);
                        }
                    }
                }
            }
        }

        let resolved_email = auth
            .email
            .clone()
            .or_else(|| parse_codex_wham_email(&val));
        return CodexFetchOutcome::Ok {
            quota: Box::new(quota),
            email: resolved_email,
        };
    }
}

pub async fn run_quota_tick(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &Arc<AppLocks>,
    sink: &dyn AppEventSink,
    agy_backend: &Arc<dyn AgyCliBackend>,
    payload: WorkerQuotaTickPayload,
) -> Result<SingleRefreshStatus, ErrorPayload> {
    run_quota_tick_filtered(store, runtime, locks, sink, agy_backend, payload, None).await
}

pub(crate) async fn run_quota_tick_filtered(
    store: &Store,
    runtime: &ProxyRuntimeState,
    locks: &Arc<AppLocks>,
    sink: &dyn AppEventSink,
    agy_backend: &Arc<dyn AgyCliBackend>,
    payload: WorkerQuotaTickPayload,
    targets: Option<std::collections::HashSet<String>>,
) -> Result<SingleRefreshStatus, ErrorPayload> {
    let telemetry_job = runtime
        .telemetry
        .get()
        .and_then(|producer| producer.begin());
    let want_codex = payload.tool_id.is_none() || payload.tool_id == Some(ToolId::Codex);
    let want_agy = payload.tool_id.is_none() || payload.tool_id == Some(ToolId::Antigravity);

    let st_init = store.clone();
    let initial_state = tokio::task::spawn_blocking(move || {
        st_init
            .load_state_resilient()
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))
            .map(|o| o.state)
    })
    .await
    .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))??;

    // 1. Validate explicit pre-conditions & acquire locks according to trigger rules
    let mut _codex_guard: Option<AtomicFlagGuard<'_>> = None;
    let mut _agy_guard: Option<AtomicFlagGuard<'_>> = None;
    let mut run_codex = false;
    let mut run_agy = false;

    #[cfg(target_os = "macos")]
    if payload.tool_id == Some(ToolId::Antigravity) {
        return Err(ErrorPayload::new(
            ErrorCode::UnsupportedPlatform,
            "Antigravity auto quota/session sync is unsupported on macOS.",
        ));
    }

    let agy_detected = cfg!(windows)
        && initial_state.tool_setups.antigravity.detected
        && initial_state.tool_setups.antigravity.binary_path.is_some();

    match payload.trigger {
        QuotaTrigger::Startup | QuotaTrigger::Timer | QuotaTrigger::Recovery => {
            if want_codex {
                _codex_guard = try_acquire_auto_flag(
                    &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)],
                    &locks.auto_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)],
                );
                run_codex = _codex_guard.is_some();
            }
            if want_agy && agy_detected && !locks.is_agy_auth_busy() {
                _agy_guard = try_acquire_auto_flag(
                    &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Antigravity)],
                    &locks.auto_refresh_in_flight[AppLocks::tool_index(ToolId::Antigravity)],
                );
                run_agy = _agy_guard.is_some();
            }
            if !run_codex && !run_agy {
                return Ok(SingleRefreshStatus::Success);
            }
        }
        QuotaTrigger::Manual => {
            if payload.tool_id == Some(ToolId::Antigravity) {
                if !agy_detected {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrCliMissing,
                        ERR_MSG_CLI_MISSING,
                    ));
                }
                if locks.is_agy_auth_busy() {
                    return Err(ErrorPayload::new(ErrorCode::ErrConflict, ERR_MSG_AGY_BUSY));
                }
                _agy_guard = try_acquire_manual_flag(
                    &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Antigravity)],
                );
                if _agy_guard.is_none() {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        ERR_MSG_REFRESH_BUSY,
                    ));
                }
                run_agy = true;
            } else if payload.tool_id == Some(ToolId::Codex) {
                _codex_guard = try_acquire_manual_flag(
                    &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)],
                );
                if _codex_guard.is_none() {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        ERR_MSG_REFRESH_BUSY,
                    ));
                }
                run_codex = true;
            } else {
                // tool_id == None (All)
                _codex_guard = try_acquire_manual_flag(
                    &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)],
                );
                run_codex = _codex_guard.is_some();

                if agy_detected && !locks.is_agy_auth_busy() {
                    _agy_guard = try_acquire_manual_flag(
                        &locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Antigravity)],
                    );
                    run_agy = _agy_guard.is_some();
                }

                if !run_codex && !run_agy {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrConflict,
                        ERR_MSG_REFRESH_BUSY,
                    ));
                }
            }
        }
        QuotaTrigger::AccountAdded | QuotaTrigger::PrimeConfirm | QuotaTrigger::ScheduledPrime => {
            run_codex = want_codex;
            run_agy = want_agy && agy_detected && !locks.is_agy_auth_busy();
        }
    }

    // 2. Collect scan targets under short snapshot (NO network I/O under state lock)
    let read_lease = run_codex.then(|| runtime.quota_reads.begin());
    let read_id = read_lease.as_ref().map(|lease| lease.id);
    let now = Utc::now();
    let mut codex_targets: Vec<(StoredCodexAccount, PathBuf)> = Vec::new();
    if run_codex {
        for acc in &initial_state.codex_accounts {
            if targets.as_ref().is_some_and(|ids| !ids.contains(&acc.id)) {
                continue;
            }
            if payload.trigger == QuotaTrigger::Recovery && !acc.pool_enabled {
                continue;
            }
            if let Some(ref target_id) = payload.account_id {
                if &acc.id != target_id {
                    continue;
                }
            }
            if !payload.force && acc.state == AccountState::NeedsLogin {
                continue;
            }
            if !payload.force {
                if let Some(ref until_str) = acc
                    .quota
                    .as_ref()
                    .and_then(|q| q.rate_limited_until.clone())
                {
                    if DateTime::parse_from_rfc3339(until_str).is_ok_and(|dt| dt > now) {
                        continue;
                    }
                }
            }
            if let Ok(cfg_dir) = resolve_codex_config_dir(store, &initial_state, acc) {
                codex_targets.push((acc.clone(), cfg_dir));
            }
        }
    }

    let client = build_no_redirect_http_client(Duration::from_secs(15), Duration::from_secs(20))?;

    let pre_epoch = locks.current_agy_auth_epoch();

    // 3. Perform external I/O concurrently outside lock
    let quota_ctx = CodexQuotaCtx {
        client: &client,
        store,
        runtime,
        locks,
        sink,
    };

    let codex_fut = async {
        let mut results: HashMap<String, CodexFetchOutcome> = HashMap::new();
        for (acc, cfg_dir) in &codex_targets {
            let outcome = fetch_single_codex_quota(
                &quota_ctx,
                acc,
                cfg_dir,
                initial_state.settings.auto_refresh_codex_oauth,
                payload.trigger,
            )
            .await;
            results.insert(acc.id.clone(), outcome);
        }
        results
    };

    let models_fut = async {
        if run_codex && (payload.trigger == QuotaTrigger::Startup || payload.discover_models) {
            if let Some(ref bin) = initial_state.tool_setups.codex.binary_path {
                let bin_path = PathBuf::from(bin);
                tokio::task::spawn_blocking(move || discover_codex_models_sync(&bin_path))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            }
        } else {
            None
        }
    };

    let codex_version_fut = async {
        if run_codex
            && should_check_codex_version(payload.trigger, &initial_state.tool_setups.codex, now)
        {
            if let Ok(ver_client) =
                build_no_redirect_http_client(Duration::from_secs(5), Duration::from_secs(8))
            {
                fetch_codex_latest_version(&ver_client, &runtime.endpoints.codex_npm_latest_url)
                    .await
            } else {
                None
            }
        } else {
            None
        }
    };

    let agy_fut = async {
        if !run_agy {
            return None;
        }
        let bin = initial_state.tool_setups.antigravity.binary_path.as_ref()?;
        let bin_path = PathBuf::from(bin);
        let backend = Arc::clone(agy_backend);
        let store_agy = store.clone();
        let existing_agys = initial_state.antigravity_accounts.clone();

        tokio::task::spawn_blocking(move || match backend.login_status(&bin_path) {
            Ok(None) => Some(AgyFetchOutcome::NotSignedIn),
            Ok(Some(email)) => {
                let existing_agy = existing_agys
                    .iter()
                    .find(|a| a.email.eq_ignore_ascii_case(&email));
                let mut captured_cred = None;
                let mut cred_failed_or_empty = false;
                let needs_cred = existing_agy.is_none_or(|acc| {
                    acc.state == AccountState::NeedsLogin
                        || store_agy
                            .antigravity_cred_path(&acc.id)
                            .map(|p| !p.exists())
                            .unwrap_or(true)
                });
                if needs_cred {
                    match backend.cred_read() {
                        Ok(Some(rec)) => captured_cred = Some(rec),
                        Ok(None) | Err(_) => cred_failed_or_empty = true,
                    }
                }
                let usage_res = backend
                    .usage_json(&bin_path)
                    .and_then(|val| parse_agy_usage_json(&val, Utc::now()));
                Some(AgyFetchOutcome::SignedIn(Box::new(AgySignedInOutcome {
                    email,
                    captured_cred,
                    cred_failed_or_empty,
                    quota: usage_res,
                })))
            }
            Err(e) => Some(AgyFetchOutcome::CliError(e)),
        })
        .await
        .ok()
        .flatten()
    };

    let (codex_results, discovered_models, codex_latest_version, agy_outcome) =
        tokio::join!(codex_fut, models_fut, codex_version_fut, agy_fut);

    // 4. Merge-Under-Lock
    let merge_now = Utc::now();
    let prev_serving = runtime.serving_id();
    let store_merge = store.clone();
    let runtime_merge = runtime;
    let locks_merge = Arc::clone(locks);
    let agy_outcome_merge = agy_outcome.clone();
    let models_merge = discovered_models.clone();

    // Note: runtime_merge is borrowed, so update runtime RAM fields cleanly outside closure or pass Arc?
    // Wait: runtime is &ProxyRuntimeState (not Arc). Perform state.json merge inside spawn_blocking,
    // and apply RAM updates right around it or collect actions!
    let mut actions_clear_errored: Vec<String> = Vec::new();
    let mut actions_set_cooldown: Vec<(String, u64)> = Vec::new();

    let single_codex_id = if payload.tool_id == Some(ToolId::Codex) {
        payload.account_id.clone()
    } else {
        None
    };
    let reads_merge = runtime.quota_reads.clone();
    let merged = tokio::task::spawn_blocking(move || {
        let _merge_guard = reads_merge.merge.lock().unwrap_or_else(|e| e.into_inner());
        let mut applied = std::collections::HashSet::new();
        let mut failover_reason: Option<FailoverReason> = None;
        let mut clear_errored: Vec<String> = Vec::new();
        let mut set_cooldown: Vec<(String, u64)> = Vec::new();

        let st_res = store_merge
            .update_state(|state| {
                // Apply Codex quota outcomes only to accounts that STILL exist (prevent resurrection!)
                for acc in &mut state.codex_accounts {
                    let Some(outcome) = codex_results.get(&acc.id) else {
                        continue;
                    };
                    if read_id.is_some_and(|id| !reads_merge.can_commit(id, &acc.id)) {
                        continue;
                    }
                    applied.insert(acc.id.clone());
                    match outcome {
                        CodexFetchOutcome::Ok { quota, email } => {
                            let quota = quota.as_ref();
                            clear_errored.push(acc.id.clone());
                            acc.plan = quota.plan.clone().or_else(|| acc.plan.clone());
                            if let Some(em) = email {
                                acc.email = Some(em.clone());
                            }
                            acc.quota = Some(quota.clone());
                            let exhausted = quota.five_hour.remaining_pct.is_some_and(|p| p <= 0.0)
                                || quota.weekly.remaining_pct.is_some_and(|p| p <= 0.0);
                            acc.state = if exhausted {
                                AccountState::Exhausted
                            } else {
                                AccountState::Idle
                            };
                            if let Some(ref mut wl) = acc.weekly_lock {
                                if wl.enabled {
                                    if let Some(w_pct) = quota.weekly.remaining_pct {
                                        wl.locked = w_pct <= f64::from(wl.remaining_threshold);
                                        if wl.locked
                                            && prev_serving.as_deref() == Some(acc.id.as_str())
                                        {
                                            failover_reason = Some(FailoverReason::WeeklyLock);
                                        }
                                    }
                                }
                            }
                        }
                        CodexFetchOutcome::NeedsLogin => {
                            acc.state = AccountState::NeedsLogin;
                            if prev_serving.as_deref() == Some(acc.id.as_str()) {
                                failover_reason = Some(FailoverReason::Auth401);
                            }
                        }
                        CodexFetchOutcome::RateLimited {
                            retry_after_secs,
                            message,
                        } => {
                            let until = (merge_now
                                + ChronoDuration::seconds(*retry_after_secs as i64))
                            .to_rfc3339();
                            set_cooldown.push((acc.id.clone(), *retry_after_secs));
                            let preserved = preserve_quota_on_error(
                                acc.quota.as_ref(),
                                message,
                                Some(until),
                                merge_now,
                                false,
                            );
                            let no_zero_left =
                                !preserved.five_hour.remaining_pct.is_some_and(|p| p <= 0.0)
                                    && !preserved.weekly.remaining_pct.is_some_and(|p| p <= 0.0);
                            if acc.state == AccountState::Exhausted && no_zero_left {
                                acc.state = AccountState::Idle;
                            }
                            acc.quota = Some(preserved);
                            if prev_serving.as_deref() == Some(acc.id.as_str()) {
                                failover_reason = Some(FailoverReason::RateLimit429);
                            }
                        }
                        CodexFetchOutcome::TransientError {
                            message,
                            set_cooldown: do_cool,
                            ..
                        } => {
                            if *do_cool {
                                set_cooldown.push((acc.id.clone(), 60));
                            }
                            let preserved = preserve_quota_on_error(
                                acc.quota.as_ref(),
                                message,
                                None,
                                merge_now,
                                false,
                            );
                            let no_zero_left =
                                !preserved.five_hour.remaining_pct.is_some_and(|p| p <= 0.0)
                                    && !preserved.weekly.remaining_pct.is_some_and(|p| p <= 0.0);
                            if acc.state == AccountState::Exhausted && no_zero_left {
                                acc.state = AccountState::Idle;
                            }
                            acc.quota = Some(preserved);
                            if *do_cool && prev_serving.as_deref() == Some(acc.id.as_str()) {
                                failover_reason = Some(FailoverReason::NetworkError);
                            }
                        }
                    }
                }

                if let Some(ref models) = models_merge {
                    state.model_registry.tool_id = ToolId::Codex;
                    state.model_registry.models = models.clone();
                    state.model_registry.updated_at = Some(merge_now.to_rfc3339());
                }

                if let Some(ref latest_ver) = codex_latest_version {
                    state.tool_setups.codex.latest_version = Some(latest_ver.clone());
                    state.tool_setups.codex.version_checked_at = Some(merge_now.to_rfc3339());
                    state.tool_setups.codex.update_available = is_version_outdated(
                        state.tool_setups.codex.version.as_deref(),
                        Some(latest_ver.as_str()),
                    );
                }

                if let Some(ref agy_res) = agy_outcome_merge {
                    // Only mutate AGY state if no concurrent CMD-19/20 swap/login ran or is busy.
                    if !locks_merge.is_agy_auth_busy()
                        && locks_merge.current_agy_auth_epoch() == pre_epoch
                    {
                        match agy_res {
                            AgyFetchOutcome::NotSignedIn => {
                                state.active_antigravity_account_id = None;
                            }
                            AgyFetchOutcome::SignedIn(signed) => {
                                let AgySignedInOutcome {
                                    email,
                                    captured_cred,
                                    cred_failed_or_empty,
                                    quota,
                                } = signed.as_ref();
                                let target_id = upsert_antigravity_account(
                                    state,
                                    email,
                                    &merge_now.to_rfc3339(),
                                );

                                let mut dpapi_save_failed = false;
                                if let Some(ref rec) = captured_cred {
                                    if save_agy_cred_dpapi(&store_merge, &target_id, rec).is_err() {
                                        dpapi_save_failed = true;
                                    }
                                }

                                let cred_exists = store_merge
                                    .antigravity_cred_path(&target_id)
                                    .map(|p| p.is_file())
                                    .unwrap_or(false);

                                if let Some(acc) = state
                                    .antigravity_accounts
                                    .iter_mut()
                                    .find(|a| a.id == target_id)
                                {
                                    if *cred_failed_or_empty || dpapi_save_failed || !cred_exists {
                                        acc.state = AccountState::NeedsLogin;
                                    } else if acc.state == AccountState::NeedsLogin
                                        && captured_cred.is_some()
                                    {
                                        acc.state = AccountState::Idle;
                                    }
                                    match quota {
                                        Ok(q) => {
                                            acc.plan = q.plan.clone().or_else(|| acc.plan.clone());
                                            acc.quota = Some(q.clone());
                                        }
                                        Err(err) => {
                                            let preserved = preserve_quota_on_error(
                                                acc.quota.as_ref(),
                                                &err.message,
                                                None,
                                                merge_now,
                                                true,
                                            );
                                            acc.quota = Some(preserved);
                                        }
                                    }
                                }
                                state.active_antigravity_account_id = Some(target_id);
                            }
                            AgyFetchOutcome::CliError(err) => {
                                if let Some(ref active_id) = state.active_antigravity_account_id {
                                    if let Some(acc) = state
                                        .antigravity_accounts
                                        .iter_mut()
                                        .find(|a| &a.id == active_id)
                                    {
                                        let preserved = preserve_quota_on_error(
                                            acc.quota.as_ref(),
                                            &err.message,
                                            None,
                                            merge_now,
                                            true,
                                        );
                                        acc.quota = Some(preserved);
                                    }
                                }
                            }
                        }
                    }
                }

                Ok(state.clone())
            })
            .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?;

        if let Some(id) = read_id {
            reads_merge.committed(
                id,
                &applied,
                &st_res.codex_accounts.iter().map(|a| a.id.clone()).collect(),
            );
        }

        let quota_samples: Vec<_> = st_res
            .codex_accounts
            .iter()
            .filter_map(|account| {
                if !applied.contains(&account.id) {
                    return None;
                }
                let CodexFetchOutcome::Ok { quota, .. } = codex_results.get(&account.id)? else {
                    return None;
                };
                if quota.error.is_some() {
                    return None;
                }
                let observed = DateTime::parse_from_rfc3339(quota.updated_at.as_deref()?)
                    .ok()?
                    .with_timezone(&Utc);
                Some(crate::ops_store::QuotaSample {
                    account_id: account.id.clone(),
                    observed_at: observed,
                    five_hour: quota.five_hour.clone(),
                    weekly: quota.weekly.clone(),
                })
            })
            .collect();
        let mut successful = std::collections::HashSet::new();
        let mut retryable = std::collections::HashSet::new();
        let mut terminal = std::collections::HashSet::new();
        for account in &applied {
            match codex_results.get(account) {
                Some(CodexFetchOutcome::Ok { .. }) => {
                    successful.insert(account.clone());
                }
                Some(CodexFetchOutcome::TransientError {
                    retryable: true, ..
                }) => {
                    retryable.insert(account.clone());
                }
                Some(_) => {
                    terminal.insert(account.clone());
                }
                None => {}
            }
        }
        let single_codex_status = single_codex_id.as_deref().and_then(|single_id| {
            codex_results.get(single_id).map(|outcome| match outcome {
                CodexFetchOutcome::Ok { .. } => SingleRefreshStatus::Success,
                CodexFetchOutcome::NeedsLogin => SingleRefreshStatus::SessionLost,
                CodexFetchOutcome::RateLimited {
                    retry_after_secs,
                    message,
                } => SingleRefreshStatus::TemporaryError(ErrorPayload::with_retry_after(
                    ErrorCode::ErrRateLimited,
                    message.clone(),
                    *retry_after_secs,
                )),
                CodexFetchOutcome::TransientError { message, .. } => {
                    SingleRefreshStatus::TemporaryError(ErrorPayload::new(
                        ErrorCode::ErrUpstream,
                        redact_and_truncate(message, 200),
                    ))
                }
            })
        });

        Ok::<_, ErrorPayload>((
            st_res,
            failover_reason,
            clear_errored,
            set_cooldown,
            single_codex_status,
            quota_samples,
            (successful, retryable, terminal),
        ))
    })
    .await
    .map_err(|e| ErrorPayload::new(ErrorCode::ErrUpstream, e.to_string()))?
    .map(
        |(st, fr, ce, sc, single_codex_status, quota_samples, report)| {
            actions_clear_errored = ce;
            actions_set_cooldown = sc;
            (st, fr, single_codex_status, quota_samples, report)
        },
    )?;

    let (
        updated_state,
        failover_reason,
        single_codex_status,
        quota_samples,
        (successful, retryable, terminal),
    ) = merged;

    for acc_id in actions_clear_errored {
        if read_id.is_none_or(|id| runtime.quota_reads.can_commit(id, &acc_id)) {
            runtime_merge.clear_errored_and_cooldown(&acc_id);
        }
    }
    for (acc_id, secs) in actions_set_cooldown {
        if read_id.is_none_or(|id| runtime.quota_reads.can_commit(id, &acc_id)) {
            runtime_merge.set_cooldown(&acc_id, secs);
        }
    }
    if let Some(models) = discovered_models {
        *runtime_merge
            .model_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = models;
    }

    let reason = failover_reason.unwrap_or(FailoverReason::QuotaThreshold);
    if let Some(job) = &telemetry_job {
        for sample in quota_samples {
            job.submit(crate::ops_store::TelemetryRecord::Quota {
                epoch: job.epoch(),
                sample,
            });
        }
    }
    sync_serving_account(
        &updated_state,
        runtime,
        sink,
        reason,
        None,
        false,
        telemetry_job.as_ref(),
    );

    emit_snapshot_and_tray(&updated_state, runtime, sink);
    if let Some(lease) = &read_lease {
        lease.publish(successful, retryable, terminal);
    }

    // Determine single-account outcome for CMD-04 contract
    if let Some(status) = single_codex_status {
        return Ok(status);
    }
    if payload.account_id.is_some() && payload.tool_id == Some(ToolId::Antigravity) {
        if let Some(agy_res) = agy_outcome {
            return match agy_res {
                AgyFetchOutcome::NotSignedIn => Ok(SingleRefreshStatus::SessionLost),
                AgyFetchOutcome::SignedIn(signed) => match signed.quota {
                    Ok(_) => Ok(SingleRefreshStatus::Success),
                    Err(e) => Ok(SingleRefreshStatus::TemporaryError(e)),
                },
                AgyFetchOutcome::CliError(e) => Ok(SingleRefreshStatus::TemporaryError(e)),
            };
        }
    }

    Ok(SingleRefreshStatus::Success)
}

#[cfg(test)]
mod tests {
    mod ops_tests;
    use super::*;
    #[cfg(windows)]
    use crate::models::AntigravityAccount;
    use crate::models::{AppSnapshot, WeeklyLock};
    use crate::store::StoredState;
    use axum::{response::IntoResponse, routing::get, Json, Router};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[derive(Default)]
    struct TestSink {
        snapshots: StdMutex<Vec<AppSnapshot>>,
        failovers: StdMutex<Vec<crate::models::FailoverEvent>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, event: &crate::models::FailoverEvent) {
            self.failovers.lock().unwrap().push(event.clone());
        }
        fn emit_prime_now_done(&self, _event: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _event: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    struct MockAgy {
        status_email: StdMutex<Option<String>>,
        usage_payload: StdMutex<Result<Value, ErrorPayload>>,
        cred: StdMutex<Option<WinCredentialRecord>>,
    }

    impl AgyCliBackend for MockAgy {
        fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
            Ok(self.status_email.lock().unwrap().clone())
        }
        fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
            self.usage_payload.lock().unwrap().clone()
        }
        fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
            *self.status_email.lock().unwrap() = None;
            Ok(())
        }
        fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
            Ok(self.cred.lock().unwrap().clone())
        }
        fn cred_write(&self, record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
            *self.cred.lock().unwrap() = Some(record.clone());
            Ok(())
        }
        fn cred_delete(&self) -> Result<(), ErrorPayload> {
            *self.cred.lock().unwrap() = None;
            Ok(())
        }
    }

    fn make_jwt(exp: i64) -> String {
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#).as_bytes());
        format!("{h}.{p}.sig")
    }

    #[test]
    fn parses_real_agy_usage_json_with_rollup_and_missing_bucket() {
        let now = Utc::now();
        let raw = json!({
            "command": {
                "data": {
                    "plan": "pro",
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "description": "Models: Gemini 2.5 Pro, Gemini 2.5 Flash",
                            "buckets": [
                                { "window": "5h", "remaining_fraction": 0.85, "reset_time": "2026-12-16T15:00:00Z" },
                                { "window": "weekly", "remaining_fraction": 0.90, "reset_time": "2026-12-20T00:00:00Z" }
                            ]
                        },
                        {
                            "name": "Claude and GPT models",
                            "description": "Claude Sonnet 4.5, GPT-5",
                            "buckets": [
                                { "window": "5h", "remaining_fraction": 0.40, "reset_time": "2026-12-16T14:00:00Z" }
                            ]
                        }
                    ]
                }
            }
        });
        let q = parse_agy_usage_json(&raw, now).unwrap();
        let buckets = q.antigravity_buckets.unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].group, AntigravityBucketGroupId::Gemini);
        assert_eq!(buckets[0].title, "Gemini models");
        assert_eq!(buckets[0].subtitle, "Gemini 2.5 Pro, Gemini 2.5 Flash");
        assert_eq!(buckets[1].group, AntigravityBucketGroupId::ClaudeGpt);
        assert_eq!(buckets[1].title, "Claude & GPT");
        assert_eq!(buckets[1].weekly.remaining_pct, None);
        // Rollup picks min 5h (40%) and min weekly (90%)
        assert_eq!(q.five_hour.remaining_pct, Some(40.0));
        assert_eq!(q.five_hour.reset_at.as_deref(), Some("2026-12-16T14:00:00Z"));
        assert_eq!(q.weekly.remaining_pct, Some(90.0));
        assert_eq!(q.plan.as_deref(), Some("Pro"));
    }

    #[test]
    fn preserve_on_error_clears_expired_windows_and_resets_exhausted_to_idle() {
        let now = Utc::now();
        let past = (now - ChronoDuration::seconds(60)).to_rfc3339();
        let future = (now + ChronoDuration::seconds(3600)).to_rfc3339();

        let existing = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5-hour left".into(),
                remaining_pct: Some(0.0),
                reset_at: Some(past),
            },
            weekly: QuotaWindow {
                label: "Weekly left".into(),
                remaining_pct: Some(75.0),
                reset_at: Some(future.clone()),
            },
            ..Default::default()
        };
        let preserved = preserve_quota_on_error(
            Some(&existing),
            "HTTP 502 with Bearer secret_token_123",
            None,
            now,
            false,
        );
        assert_eq!(preserved.five_hour.remaining_pct, None);
        assert_eq!(preserved.five_hour.reset_at, None);
        assert_eq!(preserved.weekly.remaining_pct, Some(75.0));
        assert_eq!(preserved.weekly.reset_at, Some(future));
        assert!(preserved.error.as_deref().unwrap().contains("Bearer [REDACTED]"));
        assert!(!preserved.error.as_deref().unwrap().contains("secret_token_123"));
    }

    #[tokio::test]
    async fn manual_does_not_conflict_with_auto_and_merge_does_not_resurrect_deleted_account() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk01-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let mock_app = Router::new().route(
            "/backend-api/wham/usage",
            get(|| async {
                Json(json!({
                    "plan_type": "plus",
                    "rate_limit": {
                        "primary_window": { "used_percent": 20.0, "limit_window_seconds": 18000, "reset_at": 1893456000 },
                        "secondary_window": { "used_percent": 85.0, "limit_window_seconds": 604800, "reset_at": 1893974400 }
                    }
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let mut state = StoredState::default();
        state.codex_accounts = vec![
            StoredCodexAccount {
                id: "cdx_keep".into(),
                name: "Keep".into(),
                email: None,
                plan: None,
                is_default: false,
                order: 1,
                state: AccountState::Exhausted,
                pool_enabled: true,
                weekly_lock: Some(WeeklyLock {
                    enabled: true,
                    remaining_threshold: 20,
                    locked: false,
                }),
                quota: None,
                last_used_at: None,
            },
            StoredCodexAccount {
                id: "cdx_del".into(),
                name: "DeleteMe".into(),
                email: None,
                plan: None,
                is_default: false,
                order: 2,
                state: AccountState::Idle,
                pool_enabled: true,
                weekly_lock: None,
                quota: None,
                last_used_at: None,
            },
        ];
        store.save_state(&state).unwrap();

        for id in ["cdx_keep", "cdx_del"] {
            let acc_dir = store.account_dir(&ToolId::Codex, id).unwrap();
            std::fs::create_dir_all(&acc_dir).unwrap();
            std::fs::write(
                acc_dir.join("auth.json"),
                serde_json::to_vec(&json!({
                    "tokens": { "access_token": make_jwt(Utc::now().timestamp() + 3600), "refresh_token": "rt" }
                }))
                .unwrap(),
            )
            .unwrap();
        }

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/backend-api/wham/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let sink = TestSink::default();
        let agy_mock: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
            status_email: StdMutex::new(None),
            usage_payload: StdMutex::new(Err(ErrorPayload::new(ErrorCode::ErrUpstream, "unused"))),
            cred: StdMutex::new(None),
        });

        // Simulate auto_refresh_in_flight[Codex] = true; Manual must STILL run!
        locks.auto_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(true, Ordering::Release);

        // Also delete `cdx_del` right before Merge-Under-Lock via another thread isn't trivial without hook,
        // so test both: manual runs while auto is true, and WeeklyLock locks cdx_keep (weekly 15% <= 20%) while preserving pool_enabled=true!
        let res = run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_mock,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(res, SingleRefreshStatus::Success));
        locks.auto_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(false, Ordering::Release);

        let updated = store.load_state_resilient().unwrap().state;
        let keep = updated
            .codex_accounts
            .iter()
            .find(|a| a.id == "cdx_keep")
            .unwrap();
        assert_eq!(keep.state, AccountState::Idle);
        assert!(keep.pool_enabled); // Preserved!
        assert!(keep.weekly_lock.as_ref().unwrap().locked); // 15% remaining <= 20%
        assert_eq!(keep.quota.as_ref().unwrap().five_hour.remaining_pct, Some(80.0));

        // Verify auto tick IS skipped silently when manual_refresh_in_flight[Codex] is busy
        locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(true, Ordering::Release);
        let manual_busy_err = run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_mock,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(manual_busy_err.code, ErrorCode::ErrConflict);

        let auto_skip = run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_mock,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Timer,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(auto_skip, SingleRefreshStatus::Success));
        locks.manual_refresh_in_flight[AppLocks::tool_index(ToolId::Codex)]
            .store(false, Ordering::Release);

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agy_auto_capture_and_merge_does_not_resurrect_concurrently_deleted_codex() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk01-race-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        let req_started = Arc::new(tokio::sync::Notify::new());
        let allow_resp = Arc::new(tokio::sync::Notify::new());
        let req_started_srv = Arc::clone(&req_started);
        let allow_resp_srv = Arc::clone(&allow_resp);

        let mock_app = Router::new().route(
            "/backend-api/wham/usage",
            get(move || {
                let rs = Arc::clone(&req_started_srv);
                let ar = Arc::clone(&allow_resp_srv);
                async move {
                    rs.notify_one();
                    ar.notified().await;
                    Json(json!({
                        "plan_type": "plus",
                        "rate_limit": {
                            "primary_window": { "used_percent": 10.0, "limit_window_seconds": 18000, "reset_at": 1893456000 }
                        }
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let mut state = StoredState::default();
        state.tool_setups.antigravity = crate::models::CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: crate::models::CliSetupSource::Default,
            ..crate::models::CliSetupInfo::empty(ToolId::Antigravity)
        };
        state.codex_accounts = vec![StoredCodexAccount {
            id: "cdx_victim".into(),
            name: "Victim".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        }];
        store.save_state(&state).unwrap();

        let acc_dir = store.account_dir(&ToolId::Codex, "cdx_victim").unwrap();
        std::fs::create_dir_all(&acc_dir).unwrap();
        std::fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": make_jwt(Utc::now().timestamp() + 3600), "refresh_token": "rt" }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/backend-api/wham/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let agy_mock = Arc::new(MockAgy {
            status_email: StdMutex::new(Some("Dev.User@Example.COM".into())),
            usage_payload: StdMutex::new(Ok(json!({
                "command": {
                    "data": {
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "description": "Gemini 2.5 Pro",
                                "buckets": [
                                    { "window": "5h", "remaining_fraction": 0.75, "reset_time": "2027-01-01T00:00:00Z" }
                                ]
                            }
                        ]
                    }
                }
            }))),
            cred: StdMutex::new(Some(WinCredentialRecord {
                cred_type: 1,
                target_name: "gemini:antigravity-unified".into(),
                user_name: Some("dev.user@example.com".into()),
                persist: 2,
                credential_blob: b"agy-secret-blob".to_vec(),
            })),
        });

        let store_task = store.clone();
        let rt_task = Arc::clone(&runtime);
        let locks_task = Arc::clone(&locks);
        let sink_task = Arc::clone(&sink);
        let agy_task: Arc<dyn AgyCliBackend> = agy_mock.clone();
        let handle = tokio::spawn(async move {
            run_quota_tick(
                &store_task,
                &rt_task,
                &locks_task,
                sink_task.as_ref(),
                &agy_task,
                WorkerQuotaTickPayload {
                    tool_id: None,
                    account_id: None,
                    trigger: QuotaTrigger::Manual,
                    force: true,
                    discover_models: false,
                },
            )
            .await
        });

        // Wait until HTTP request is in-flight outside lock, then delete `cdx_victim`!
        req_started.notified().await;
        store
            .update_state(|st| {
                st.codex_accounts.retain(|a| a.id != "cdx_victim");
                Ok(())
            })
            .unwrap();
        allow_resp.notify_one();

        let _ = handle.await.unwrap().unwrap();
        let after = store.load_state_resilient().unwrap().state;
        assert!(
            after.codex_accounts.is_empty(),
            "Merge-Under-Lock must NOT resurrect deleted cdx_victim"
        );
        assert_eq!(after.antigravity_accounts.len(), 1);
        let captured = &after.antigravity_accounts[0];
        assert!(captured.id.starts_with("agy_"));
        assert_eq!(captured.email, "dev.user@example.com");
        assert!(captured.last_used_at.is_some());
        assert_eq!(
            after.active_antigravity_account_id.as_deref(),
            Some(captured.id.as_str())
        );
        assert!(store.antigravity_cred_path(&captured.id).unwrap().exists());

        // Preserve-on-error on AGY clears expired buckets & updates rollup
        let now = Utc::now();
        let expired_agy = QuotaInfo {
            five_hour: QuotaWindow {
                label: "5-hour left".into(),
                remaining_pct: Some(50.0),
                reset_at: Some((now - ChronoDuration::seconds(10)).to_rfc3339()),
            },
            weekly: QuotaWindow {
                label: "Weekly left".into(),
                remaining_pct: Some(80.0),
                reset_at: Some((now + ChronoDuration::seconds(500)).to_rfc3339()),
            },
            antigravity_buckets: Some(vec![AntigravityBucketGroup {
                group: AntigravityBucketGroupId::Gemini,
                title: "Gemini models".into(),
                subtitle: "Gemini".into(),
                five_hour: QuotaWindow {
                    label: "5-hour left".into(),
                    remaining_pct: Some(50.0),
                    reset_at: Some((now - ChronoDuration::seconds(10)).to_rfc3339()),
                },
                weekly: QuotaWindow {
                    label: "Weekly left".into(),
                    remaining_pct: Some(80.0),
                    reset_at: Some((now + ChronoDuration::seconds(500)).to_rfc3339()),
                },
            }]),
            ..Default::default()
        };
        let pres_agy = preserve_quota_on_error(Some(&expired_agy), "agy error", None, now, true);
        assert_eq!(pres_agy.five_hour.remaining_pct, None);
        assert_eq!(pres_agy.weekly.remaining_pct, Some(80.0));

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn wrk01_skips_overwriting_active_antigravity_when_auth_epoch_bumps_concurrently() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk01-epoch-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();

        struct SyncAgy {
            started_tx: StdMutex<Option<std::sync::mpsc::SyncSender<()>>>,
            proceed_rx: StdMutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl AgyCliBackend for SyncAgy {
            fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
                if let Some(tx) = self.started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.proceed_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(3));
                }
                Ok(Some("stale@example.com".into()))
            }
            fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
                Ok(json!({"command": {"data": {"groups": []}}}))
            }
            fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
                Ok(None)
            }
            fn cred_write(&self, _record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
                Ok(())
            }
            fn cred_delete(&self) -> Result<(), ErrorPayload> {
                Ok(())
            }
        }

        let mut state = StoredState::default();
        state.tool_setups.antigravity = crate::models::CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some(r"C:\fake\agy.exe".into()),
            default_config_dir: None,
            detected: true,
            version: Some("1.5.30".into()),
            source: crate::models::CliSetupSource::Default,
            ..crate::models::CliSetupInfo::empty(ToolId::Antigravity)
        };
        state.antigravity_accounts = vec![
            AntigravityAccount {
                id: "agy_stale".into(),
                email: "stale@example.com".into(),
                name: "Stale".into(),
                initials: "ST".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
            AntigravityAccount {
                id: "agy_swapped".into(),
                email: "swapped@example.com".into(),
                name: "Swapped".into(),
                initials: "SW".into(),
                plan: None,
                state: AccountState::Idle,
                quota: None,
                last_used_at: None,
            },
        ];
        state.active_antigravity_account_id = Some("agy_stale".into());
        store.save_state(&state).unwrap();

        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(SyncAgy {
            started_tx: StdMutex::new(Some(started_tx)),
            proceed_rx: StdMutex::new(Some(proceed_rx)),
        });

        let st_task = store.clone();
        let rt_task = Arc::clone(&runtime);
        let locks_task = Arc::clone(&locks);
        let sink_task = Arc::clone(&sink);
        let agy_task = Arc::clone(&agy_backend);
        let handle = tokio::spawn(async move {
            run_quota_tick(
                &st_task,
                &rt_task,
                &locks_task,
                sink_task.as_ref(),
                &agy_task,
                WorkerQuotaTickPayload {
                    tool_id: Some(ToolId::Antigravity),
                    account_id: None,
                    trigger: QuotaTrigger::Manual,
                    force: true,
                    discover_models: false,
                },
            )
            .await
        });

        // Wait until WRK-01 is inside external AGY CLI call
        tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(3)))
            .await
            .unwrap()
            .unwrap();

        // Simulate concurrent CMD-19 completing a swap to `agy_swapped` and bumping epoch!
        store
            .update_state(|st| {
                st.active_antigravity_account_id = Some("agy_swapped".into());
                Ok(())
            })
            .unwrap();
        locks.bump_agy_auth_epoch();
        let _ = proceed_tx.send(());

        let _ = handle.await.unwrap().unwrap();
        let after = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after.active_antigravity_account_id.as_deref(),
            Some("agy_swapped"),
            "WRK-01 must NOT overwrite concurrent swap when agy_auth_epoch bumped"
        );

        // Also verify AGY auto-capture with empty/failed cred_read sets NeedsLogin consistently!
        let agy_no_cred: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
            status_email: StdMutex::new(Some("nocred@example.com".into())),
            usage_payload: StdMutex::new(Ok(json!({"command": {"data": {"groups": []}}}))),
            cred: StdMutex::new(None),
        });
        let _ = run_quota_tick(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_no_cred,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Antigravity),
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        let after2 = store.load_state_resilient().unwrap().state;
        let captured_missing = after2
            .antigravity_accounts
            .iter()
            .find(|a| a.email == "nocred@example.com")
            .unwrap();
        assert_eq!(captured_missing.state, AccountState::NeedsLogin);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_codex_quota_rejects_oversized_usage_and_error_bodies() {
        let dir = std::env::temp_dir().join(format!("aisw-quota-bound-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_srv = Arc::clone(&mode);

        let mock_app = Router::new().route(
            "/backend-api/wham/usage",
            get(move || {
                let mode = Arc::clone(&mode_srv);
                async move {
                    let m = mode.load(Ordering::Acquire);
                    if m == 0 {
                        (
                            axum::http::StatusCode::OK,
                            format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_QUOTA_RESPONSE_BYTES + 128)),
                        )
                            .into_response()
                    } else if m == 1 {
                        (
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                            "e".repeat(MAX_QUOTA_ERROR_BODY_BYTES + 128),
                        )
                            .into_response()
                    } else {
                        let chunks = (0..5).map(|_| {
                            Ok::<_, std::convert::Infallible>(vec![
                                b'e';
                                MAX_QUOTA_ERROR_BODY_BYTES / 2
                            ])
                        });
                        axum::response::Response::builder()
                            .status(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                            .body(axum::body::Body::from_stream(futures_util::stream::iter(
                                chunks,
                            )))
                            .unwrap()
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let account = StoredCodexAccount {
            id: "cdx_bound".into(),
            name: "Bound Test".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        };
        let state = StoredState {
            codex_accounts: vec![account.clone()],
            ..StoredState::default()
        };
        store.save_state(&state).unwrap();

        let acc_dir = store.account_dir(&ToolId::Codex, "cdx_bound").unwrap();
        std::fs::create_dir_all(&acc_dir).unwrap();
        std::fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": make_jwt(Utc::now().timestamp() + 3600), "refresh_token": "rt" }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.wham_usage_url =
            format!("http://127.0.0.1:{port}/backend-api/wham/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        let locks = AppLocks::default();
        let sink = TestSink::default();
        let client =
            build_no_redirect_http_client(Duration::from_secs(5), Duration::from_secs(10))
                .unwrap();
        let ctx = CodexQuotaCtx {
            client: &client,
            store: &store,
            runtime: &runtime,
            locks: &locks,
            sink: &sink,
        };

        // Case 1: 200 OK body > 2 MiB must fail bounded with "exceeded"
        match fetch_single_codex_quota(&ctx, &account, &acc_dir, false, QuotaTrigger::Manual).await
        {
            CodexFetchOutcome::TransientError {
                message,
                set_cooldown,
                ..
            } => {
                assert!(!set_cooldown);
                assert!(
                    message.contains("exceeded"),
                    "expected size limit error, got `{message}`"
                );
            }
            other => panic!("expected TransientError for >2 MiB usage body, got {other:?}"),
        }

        // Case 2: 500 error body > 64 KiB must fail with bounded concise error message
        mode.store(1, Ordering::Release);
        match fetch_single_codex_quota(&ctx, &account, &acc_dir, false, QuotaTrigger::Manual).await
        {
            CodexFetchOutcome::TransientError {
                message,
                set_cooldown,
                ..
            } => {
                assert!(!set_cooldown);
                assert!(
                    message.contains("HTTP 500") && message.contains("exceeded"),
                    "expected HTTP 500 size limit error, got `{message}`"
                );
                assert!(
                    message.len() <= 512,
                    "expected concise bounded error message, got len {}",
                    message.len()
                );
            }
            other => panic!("expected TransientError for >64 KiB 500 body, got {other:?}"),
        }

        // Case 3: Chunked 500 stream without Content-Length exceeding 64 KiB
        mode.store(2, Ordering::Release);
        match fetch_single_codex_quota(&ctx, &account, &acc_dir, false, QuotaTrigger::Manual).await
        {
            CodexFetchOutcome::TransientError {
                message,
                set_cooldown,
                ..
            } => {
                assert!(!set_cooldown);
                assert!(
                    message.contains("HTTP 500") && message.contains("exceeded"),
                    "expected HTTP 500 streaming size limit error, got `{message}`"
                );
                assert!(
                    message.len() <= 512,
                    "expected concise bounded streaming error message, got len {}",
                    message.len()
                );
            }
            other => panic!("expected TransientError for chunked >64 KiB 500 stream, got {other:?}"),
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn wrk01_rejects_antigravity_quota_sync_on_macos_without_reading_credentials() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("aisw-wrk01-mac-agy-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let called = Arc::new(AtomicBool::new(false));

        struct NeverCallAgy(Arc<AtomicBool>);
        impl AgyCliBackend for NeverCallAgy {
            fn login_status(&self, _binary_path: &Path) -> Result<Option<String>, ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(None)
            }
            fn usage_json(&self, _binary_path: &Path) -> Result<Value, ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(json!({}))
            }
            fn logout(&self, _binary_path: &Path) -> Result<(), ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn cred_read(&self) -> Result<Option<WinCredentialRecord>, ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(None)
            }
            fn cred_write(&self, _record: &WinCredentialRecord) -> Result<(), ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn cred_delete(&self) -> Result<(), ErrorPayload> {
                self.0.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let mut state = StoredState::default();
        state.tool_setups.antigravity = crate::models::CliSetupInfo {
            tool_id: ToolId::Antigravity,
            binary_path: Some("/usr/local/bin/agy".into()),
            detected: true,
            ..crate::models::CliSetupInfo::empty(ToolId::Antigravity)
        };
        store.save_state(&state).unwrap();

        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, "aisw_test123456".into()));
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(NeverCallAgy(Arc::clone(&called)));

        let err = run_quota_tick(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Antigravity),
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedPlatform);
        assert!(!called.load(Ordering::SeqCst));

        // Combined refresh on macOS must still skip Antigravity safely.
        run_quota_tick(
            &store,
            &runtime,
            &locks,
            sink.as_ref(),
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: None,
                account_id: None,
                trigger: QuotaTrigger::Startup,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        assert!(!called.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn discover_codex_models_sync_performs_initialize_initialized_and_keeps_stdin_open() {
        let dir = std::env::temp_dir().join(format!("aisw-model-disc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_bat = dir.join("fake_codex.bat");
        // Verify sequential JSON-RPC line 1 (`initialize`), then line 2 (`initialized`), then line 3 (`model/list`).
        let ps_script = dir.join("fake_server.ps1");
        std::fs::write(
            &ps_script,
            r#"
$l1 = [Console]::In.ReadLine()
if (-not $l1 -or $l1 -notmatch '"initialize"') { exit 2 }
[Console]::Out.WriteLine('{"id":1,"result":{"userAgent":"test"}}')
[Console]::Out.Flush()
$l2 = [Console]::In.ReadLine()
if (-not $l2 -or $l2 -notmatch '"initialized"') { exit 3 }
$l3 = [Console]::In.ReadLine()
if (-not $l3 -or $l3 -notmatch '"model/list"') { exit 4 }
[Console]::Out.WriteLine('{"id":2,"result":{"data":[{"id":"gpt-6.3-astra","hidden":false},{"model":"gpt-6.2-sol","hidden":false},{"id":"secret-hidden","hidden":true}]}}')
[Console]::Out.Flush()
Start-Sleep -Milliseconds 150
"#,
        )
        .unwrap();
        std::fs::write(
            &fake_bat,
            format!(
                "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File \"{}\" %*\r\n",
                ps_script.display()
            ),
        )
        .unwrap();

        // Starting PowerShell on a busy hosted runner can exceed the production
        // discovery deadline even when the protocol exchange is correct.
        let models = discover_codex_models_with_timeout(&fake_bat, Duration::from_secs(20))
            .expect("fake Codex server did not complete the model discovery exchange");
        assert_eq!(
            models,
            vec!["gpt-6.3-astra".to_string(), "gpt-6.2-sol".to_string()]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn discover_codex_models_sync_performs_initialize_initialized_and_keeps_stdin_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("aisw-model-disc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_codex = dir.join("fake_codex");
        let isolated_marker = dir.join("codex_home_seen.txt");
        let script = format!(
            r#"#!/bin/sh
printf '%s' "$CODEX_HOME" > "{marker}"
IFS= read -r l1 || exit 2
case "$l1" in *'"initialize"'*) ;; *) exit 2 ;; esac
printf '{{"id":1,"result":{{"userAgent":"test"}}}}\n'
IFS= read -r l2 || exit 3
case "$l2" in *'"initialized"'*) ;; *) exit 3 ;; esac
IFS= read -r l3 || exit 4
case "$l3" in *'"model/list"'*) ;; *) exit 4 ;; esac
printf '{{"id":2,"result":{{"data":[{{"id":"gpt-6.3-astra","hidden":false}},{{"model":"gpt-6.2-sol","hidden":false}},{{"id":"secret-hidden","hidden":true}}]}}}}\n'
sleep 0.15
"#,
            marker = isolated_marker.display()
        );
        std::fs::write(&fake_codex, script).unwrap();
        let mut perms = std::fs::metadata(&fake_codex).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_codex, perms).unwrap();

        let models = discover_codex_models_sync(&fake_codex).unwrap();
        assert_eq!(
            models,
            vec!["gpt-6.3-astra".to_string(), "gpt-6.2-sol".to_string()]
        );

        let seen_home = std::fs::read_to_string(&isolated_marker).unwrap();
        assert!(
            seen_home.contains("aisw-codex-disc-"),
            "Expected ephemeral isolated CODEX_HOME, got: {seen_home}"
        );
        assert!(
            !PathBuf::from(&seen_home).exists(),
            "Expected ephemeral CODEX_HOME to be cleaned up on Drop"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wrk01_checks_codex_latest_version_on_startup_and_respects_6h_timer_throttle() {
        let dir = std::env::temp_dir().join(format!("aisw-wrk01-ver-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let payload_mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_srv = Arc::clone(&payload_mode);

        let mock_app = Router::new().route(
            "/@openai/codex/latest",
            get(move || {
                let h = Arc::clone(&hits_srv);
                let m = Arc::clone(&mode_srv);
                async move {
                    h.fetch_add(1, Ordering::AcqRel);
                    if m.load(Ordering::Acquire) == 0 {
                        Json(json!({ "name": "@openai/codex", "version": "0.178.0" })).into_response()
                    } else {
                        Json(json!({ "name": "@openai/codex", "version": "not-semver" })).into_response()
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let mut state = StoredState::default();
        state.tool_setups.codex = crate::models::CliSetupInfo {
            tool_id: ToolId::Codex,
            binary_path: None,
            default_config_dir: None,
            detected: true,
            version: Some("codex-cli 0.175.0".into()),
            source: crate::models::CliSetupSource::Default,
            ..crate::models::CliSetupInfo::empty(ToolId::Codex)
        };
        store.save_state(&state).unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.codex_npm_latest_url =
            format!("http://127.0.0.1:{port}/@openai/codex/latest");
        let locks = Arc::new(AppLocks::default());
        let sink = TestSink::default();
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
            status_email: StdMutex::new(None),
            usage_payload: StdMutex::new(Ok(json!({}))),
            cred: StdMutex::new(None),
        });

        // 1. Startup always checks version and marks update_available = true
        run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Startup,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();

        assert_eq!(hits.load(Ordering::Acquire), 1);
        let after_startup = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_startup.tool_setups.codex.latest_version.as_deref(),
            Some("0.178.0")
        );
        assert!(after_startup.tool_setups.codex.update_available);
        assert!(after_startup.tool_setups.codex.version_checked_at.is_some());

        // 2. Timer within 6h must skip the registry check
        run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Timer,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(hits.load(Ordering::Acquire), 1);

        // 3. Invalid semver payload is ignored cleanly without wiping cached version
        payload_mode.store(1, Ordering::Release);
        run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Startup,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(hits.load(Ordering::Acquire), 2);
        let after_bad = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_bad.tool_setups.codex.latest_version.as_deref(),
            Some("0.178.0")
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wrk01_captures_and_preserves_codex_email_from_jwt_and_wham_fallback() {
        use std::sync::atomic::AtomicUsize;
        let wham_email_mode = Arc::new(AtomicUsize::new(0));
        let mode_clone = Arc::clone(&wham_email_mode);
        let mock_app = Router::new().route(
            "/wham/usage",
            get(move || {
                let m = mode_clone.load(Ordering::Acquire);
                async move {
                    let body = if m == 0 {
                        json!({
                            "email": "Wham.Fallback@Company.VN",
                            "plan_type": "plus",
                            "rate_limit": {
                                "primary_window": { "used_percent": 10.0, "limit_window_seconds": 18000 },
                                "secondary_window": { "used_percent": 20.0, "limit_window_seconds": 604800 }
                            }
                        })
                    } else {
                        json!({
                            "plan_type": "plus",
                            "rate_limit": {
                                "primary_window": { "used_percent": 15.0, "limit_window_seconds": 18000 },
                                "secondary_window": { "used_percent": 25.0, "limit_window_seconds": 604800 }
                            }
                        })
                    };
                    Json(body)
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let dir = std::env::temp_dir().join(format!("aisw-quota-email-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.codex_accounts = vec![StoredCodexAccount {
            id: "cdx_e1".into(),
            name: "Slot Email".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        }];
        store.save_state(&state).unwrap();

        let acc_dir = store.account_dir(&ToolId::Codex, "cdx_e1").unwrap();
        std::fs::create_dir_all(&acc_dir).unwrap();
        std::fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": make_jwt(Utc::now().timestamp() + 3600), "refresh_token": "rt" }
            }))
            .unwrap(),
        )
        .unwrap();

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/wham/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        runtime.endpoints.codex_npm_latest_url = format!("http://127.0.0.1:{port}/missing");
        let locks = Arc::new(AppLocks::default());
        let sink = TestSink::default();
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
            status_email: StdMutex::new(None),
            cred: StdMutex::new(None),
            usage_payload: StdMutex::new(Err(ErrorPayload::new(
                ErrorCode::ErrUpstream,
                "unused",
            ))),
        });

        run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: Some("cdx_e1".into()),
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        let after_first = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_first.codex_accounts[0].email.as_deref(),
            Some("wham.fallback@company.vn")
        );

        // Next tick without email in JWT or wham JSON must preserve existing email
        wham_email_mode.store(1, Ordering::Release);
        run_quota_tick(
            &store,
            &runtime,
            &locks,
            &sink,
            &agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: Some("cdx_e1".into()),
                trigger: QuotaTrigger::Manual,
                force: true,
                discover_models: false,
            },
        )
        .await
        .unwrap();
        let after_second = store.load_state_resilient().unwrap().state;
        assert_eq!(
            after_second.codex_accounts[0].email.as_deref(),
            Some("wham.fallback@company.vn")
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
