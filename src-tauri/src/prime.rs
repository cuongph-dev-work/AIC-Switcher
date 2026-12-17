use crate::models::{
    AppEventSink, ErrorCode, ErrorPayload, PrimeNowDoneEvent, PrimeNowKind, QuotaWindow, ToolId,
};
use crate::quota::{
    parse_codex_wham_usage, run_quota_tick, AgyCliBackend, QuotaTrigger, WorkerQuotaTickPayload,
};
use crate::redact::redact_and_truncate;
use crate::refresh::{
    read_codex_auth_info, run_isolated_refresh, CodexAuthInfo, IsolatedRefreshJob,
    IsolatedRefreshStatus, RefreshReason, TOKEN_PRE_EXPIRY_SKEW_SECS,
};
use crate::runtime::{
    apply_codex_upstream_headers, build_no_redirect_http_client, drain_response_bounded,
    emit_latest_snapshot_and_tray_async, persist_codex_needs_login, read_response_bytes_bounded,
    AppLocks, CodexForwardHeaders, ProxyRuntimeState,
};
use crate::store::Store;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CODEX_PRIME_MODEL: &str = "gpt-5.5";
const CODEX_FIVE_HOUR_SECS: i64 = 18_000;
const CODEX_ROLLING_TOLERANCE_SECS: i64 = 90;
const MAX_PRIME_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) mod scheduled;

#[derive(Clone, Copy, Debug)]
pub struct PrimeTimingConfig {
    pub poll_delay: Duration,
    pub max_polls: u32,
    pub wall_budget: Duration,
}

impl Default for PrimeTimingConfig {
    fn default() -> Self {
        Self {
            poll_delay: Duration::from_secs(10),
            max_polls: 12,
            wall_budget: Duration::from_secs(125),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimeWindowClass {
    Primeable,
    Ambiguous,
    Anchored,
    Unknown,
}

pub fn classify_five_hour_window(window: &QuotaWindow, now: DateTime<Utc>) -> PrimeWindowClass {
    if window.remaining_pct == Some(100.0) {
        return PrimeWindowClass::Primeable;
    }
    let Some(ref reset_str) = window.reset_at else {
        return PrimeWindowClass::Primeable;
    };
    let Ok(reset_dt) = DateTime::parse_from_rfc3339(reset_str) else {
        return PrimeWindowClass::Unknown;
    };
    let reset_ts = reset_dt.timestamp();
    let now_ts = now.timestamp();
    if reset_ts <= now_ts + CODEX_ROLLING_TOLERANCE_SECS {
        PrimeWindowClass::Primeable
    } else if (reset_ts - (now_ts + CODEX_FIVE_HOUR_SECS)).abs() <= CODEX_ROLLING_TOLERANCE_SECS {
        PrimeWindowClass::Ambiguous
    } else {
        PrimeWindowClass::Anchored
    }
}

pub struct PrimeLockGuard {
    locks: Arc<AppLocks>,
}

impl PrimeLockGuard {
    pub fn try_acquire(locks: Arc<AppLocks>, account_id: &str) -> Result<Self, ErrorPayload> {
        let mut guard = locks
            .prime_in_flight_account
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Err(ErrorPayload::new(
                ErrorCode::ErrConflict,
                "Đang có tác vụ Prime now khác đang chạy, vui lòng đợi hoàn tất.",
            ));
        }
        *guard = Some(account_id.to_string());
        drop(guard);
        Ok(Self { locks })
    }
}

impl Drop for PrimeLockGuard {
    fn drop(&mut self) {
        *self
            .locks
            .prime_in_flight_account
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[derive(Clone, Debug)]
pub struct PrimeNowJob {
    pub account_id: String,
    pub account_name: String,
    pub config_dir: PathBuf,
    pub is_default: bool,
    pub auto_refresh_codex_oauth: bool,
}

async fn log_prime_stage_async(store: &Store, account_id: &str, stage: &str, result: &str) {
    let store = store.clone();
    let account_id = account_id.to_string();
    let stage = stage.to_string();
    let ts = Utc::now().to_rfc3339();
    let clean_res = redact_and_truncate(result, 120);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = store.append_auto_prime_log(&format!("{ts} | {account_id} | {stage} | {clean_res}"));
    })
    .await;
}

async fn read_codex_auth_info_async(config_dir: &Path) -> Option<CodexAuthInfo> {
    let dir = config_dir.to_path_buf();
    tokio::task::spawn_blocking(move || read_codex_auth_info(&dir))
        .await
        .ok()
        .flatten()
}

fn emit_prime_done(
    sink: &dyn AppEventSink,
    job: &PrimeNowJob,
    kind: PrimeNowKind,
    message: impl Into<String>,
) {
    sink.emit_prime_now_done(&PrimeNowDoneEvent {
        account_id: job.account_id.clone(),
        account_name: job.account_name.clone(),
        kind,
        message: message.into(),
    });
}

async fn send_prime_prompt(
    client: &reqwest::Client,
    url: &str,
    access_token: &str,
    account_id_hdr: Option<&str>,
) -> Result<u16, String> {
    let body = json!({
        "model": CODEX_PRIME_MODEL,
        "instructions": "Reply exactly OK.",
        "input": "OK",
        "stream": true,
        "store": false
    });
    let req = apply_codex_upstream_headers(
        client.post(url),
        access_token,
        "text/event-stream",
        account_id_hdr,
        CodexForwardHeaders::default(),
    )
    .header(reqwest::header::CONTENT_TYPE, "application/json")
    .json(&body);

    let resp = req.send().await.map_err(|e| format!("network: {e}"))?;
    let status = resp.status().as_u16();
    // Drain entire SSE body cleanly when 2xx so provider registers completed turn
    if (200..300).contains(&status) {
        drain_response_bounded(resp, MAX_PRIME_RESPONSE_BYTES)
            .await
            .map_err(|e| format!("stream drain: {}", e.message))?;
    }
    Ok(status)
}

async fn fetch_wham_usage_once(
    client: &reqwest::Client,
    url: &str,
    access_token: &str,
    account_id_hdr: Option<&str>,
) -> Result<(u16, Option<Value>), String> {
    let req = apply_codex_upstream_headers(
        client.get(url),
        access_token,
        "application/json",
        account_id_hdr,
        CodexForwardHeaders::default(),
    );
    let resp = req.send().await.map_err(|e| format!("network: {e}"))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        let bytes = read_response_bytes_bounded(resp, MAX_PRIME_RESPONSE_BYTES)
            .await
            .map_err(|e| format!("body: {}", e.message))?;
        let val = serde_json::from_slice::<Value>(&bytes)
            .map_err(|_| "invalid JSON from /wham/usage".to_string())?;
        Ok((status, Some(val)))
    } else {
        Ok((status, None))
    }
}

pub struct PrimeJobDeps {
    pub store: Store,
    pub runtime: Arc<ProxyRuntimeState>,
    pub locks: Arc<AppLocks>,
    pub sink: Arc<dyn AppEventSink>,
    pub agy_backend: Arc<dyn AgyCliBackend>,
}

pub async fn run_prime_now_job(
    _guard: PrimeLockGuard,
    deps: PrimeJobDeps,
    job: PrimeNowJob,
    timing: PrimeTimingConfig,
) {
    let PrimeJobDeps {
        store,
        runtime,
        locks,
        sink,
        agy_backend,
    } = deps;
    // D1: Token check & optional pre_expiry refresh
    log_prime_stage_async(&store, &job.account_id, "D1", "checking token").await;
    let pre_auth = read_codex_auth_info_async(&job.config_dir).await;
    if let Some(ref info) = pre_auth {
        if !job.is_default
            && job.auto_refresh_codex_oauth
            && info
                .jwt_exp
                .is_some_and(|exp| exp <= Utc::now().timestamp() + TOKEN_PRE_EXPIRY_SKEW_SECS)
        {
            let refresh_res = run_isolated_refresh(
                &store,
                &runtime,
                &locks,
                sink.as_ref(),
                IsolatedRefreshJob {
                    account_id: job.account_id.clone(),
                    config_dir: job.config_dir.clone(),
                    is_default: job.is_default,
                    reason: RefreshReason::PreExpiry,
                    known_last_refresh: info.last_refresh.clone(),
                },
            )
            .await;
            match refresh_res.status {
                IsolatedRefreshStatus::NeedsLogin => {
                    log_prime_stage_async(&store, &job.account_id, "D1", "needs_login").await;
                    emit_prime_done(
                        sink.as_ref(),
                        &job,
                        PrimeNowKind::Error,
                        "Không thể Prime now: Phiên đăng nhập đã hết hạn.",
                    );
                    return;
                }
                IsolatedRefreshStatus::TransientError => {
                    log_prime_stage_async(&store, &job.account_id, "D1", "transient_error").await;
                    runtime.set_cooldown(&job.account_id, 60);
                    emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
                    emit_prime_done(
                        sink.as_ref(),
                        &job,
                        PrimeNowKind::Error,
                        "Không thể Prime now: Làm mới OAuth gặp lỗi tạm thời.",
                    );
                    return;
                }
                _ => {}
            }
        }
    }

    let Some(auth) = read_codex_auth_info_async(&job.config_dir).await else {
        log_prime_stage_async(&store, &job.account_id, "D1", "missing_auth").await;
        persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
        emit_prime_done(
            sink.as_ref(),
            &job,
            PrimeNowKind::Error,
            "Không thể Prime now: Thiếu thông tin đăng nhập Codex.",
        );
        return;
    };
    let Some(access_token) = auth.access_token.clone() else {
        log_prime_stage_async(&store, &job.account_id, "D1", "missing_access_token").await;
        persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
        emit_prime_done(
            sink.as_ref(),
            &job,
            PrimeNowKind::Error,
            "Không thể Prime now: Thiếu access token.",
        );
        return;
    };

    let usage_client = match build_no_redirect_http_client(
        Duration::from_secs(15),
        Duration::from_secs(20),
    ) {
        Ok(c) => c,
        Err(e) => {
            log_prime_stage_async(&store, &job.account_id, "D2", &e.message).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Không thể khởi tạo HTTP client an toàn.",
            );
            return;
        }
    };

    // D2: Read /wham/usage & classify 5h window
    let d2_res = fetch_wham_usage_once(
        &usage_client,
        &runtime.endpoints.wham_usage_url,
        &access_token,
        auth.account_id.as_deref(),
    )
    .await;
    let d2_val = match d2_res {
        Ok((200..=299, Some(val))) => val,
        Ok((code, _)) => {
            log_prime_stage_async(&store, &job.account_id, "D2", &format!("http_{code}")).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                format!("Không thể Prime now: Lỗi đọc trạng thái ({code})."),
            );
            return;
        }
        Err(e) => {
            log_prime_stage_async(&store, &job.account_id, "D2", &e).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Không thể kết nối máy chủ kiểm tra quota.",
            );
            return;
        }
    };

    let now = Utc::now();
    let Ok(parsed_quota) = parse_codex_wham_usage(&d2_val, now) else {
        log_prime_stage_async(&store, &job.account_id, "D2", "parse_error").await;
        emit_prime_done(
            sink.as_ref(),
            &job,
            PrimeNowKind::Error,
            "Không thể Prime now: Dữ liệu quota không hợp lệ.",
        );
        return;
    };

    match classify_five_hour_window(&parsed_quota.five_hour, now) {
        PrimeWindowClass::Anchored => {
            log_prime_stage_async(&store, &job.account_id, "D2", "anchored").await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Info,
                "Cửa sổ 5 giờ đã được kích hoạt sẵn",
            );
            return;
        }
        PrimeWindowClass::Unknown => {
            log_prime_stage_async(&store, &job.account_id, "D2", "unknown").await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Không xác định được trạng thái cửa sổ 5 giờ.",
            );
            return;
        }
        PrimeWindowClass::Primeable => {
            log_prime_stage_async(&store, &job.account_id, "D2", "primeable").await;
        }
        PrimeWindowClass::Ambiguous => {
            log_prime_stage_async(&store, &job.account_id, "D2", "ambiguous").await;
        }
    }

    // D3: Send minimal prompt
    let send_client = match build_no_redirect_http_client(
        Duration::from_secs(15),
        Duration::from_secs(60),
    ) {
        Ok(c) => c,
        Err(e) => {
            log_prime_stage_async(&store, &job.account_id, "D3", &e.message).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Không thể khởi tạo HTTP client an toàn.",
            );
            return;
        }
    };

    let mut d3_retried = false;
    loop {
        let Some(curr_auth) = read_codex_auth_info_async(&job.config_dir).await else {
            log_prime_stage_async(&store, &job.account_id, "D3", "missing_auth").await;
            persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Thiếu thông tin đăng nhập.",
            );
            return;
        };
        let Some(curr_token) = curr_auth.access_token.clone() else {
            log_prime_stage_async(&store, &job.account_id, "D3", "missing_token").await;
            persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Thiếu access token.",
            );
            return;
        };

        match send_prime_prompt(
            &send_client,
            &runtime.endpoints.codex_responses_url,
            &curr_token,
            curr_auth.account_id.as_deref(),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => {
                log_prime_stage_async(&store, &job.account_id, "D3", "ok").await;
                break;
            }
            Ok(401) if !job.is_default && job.auto_refresh_codex_oauth && !d3_retried => {
                d3_retried = true;
                let res = run_isolated_refresh(
                    &store,
                    &runtime,
                    &locks,
                    sink.as_ref(),
                    IsolatedRefreshJob {
                        account_id: job.account_id.clone(),
                        config_dir: job.config_dir.clone(),
                        is_default: job.is_default,
                        reason: RefreshReason::Reactive401,
                        known_last_refresh: curr_auth.last_refresh.clone(),
                    },
                )
                .await;
                match res.status {
                    IsolatedRefreshStatus::Refreshed | IsolatedRefreshStatus::AlreadyFresh => {
                        continue;
                    }
                    IsolatedRefreshStatus::NeedsLogin | IsolatedRefreshStatus::SkippedDefault => {
                        log_prime_stage_async(&store, &job.account_id, "D3", "401_needs_login")
                            .await;
                        emit_prime_done(
                            sink.as_ref(),
                            &job,
                            PrimeNowKind::Error,
                            "Không thể Prime now: Cần đăng nhập lại tài khoản.",
                        );
                        return;
                    }
                    IsolatedRefreshStatus::TransientError => {
                        log_prime_stage_async(
                            &store,
                            &job.account_id,
                            "D3",
                            "401_transient_error",
                        )
                        .await;
                        runtime.set_cooldown(&job.account_id, 60);
                        emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
                        emit_prime_done(
                            sink.as_ref(),
                            &job,
                            PrimeNowKind::Error,
                            "Không thể Prime now: Lỗi tạm thời khi làm mới OAuth.",
                        );
                        return;
                    }
                }
            }
            Ok(401 | 403) => {
                log_prime_stage_async(&store, &job.account_id, "D3", "auth_rejected").await;
                persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
                emit_prime_done(
                    sink.as_ref(),
                    &job,
                    PrimeNowKind::Error,
                    "Không thể Prime now: Phiên đăng nhập bị từ chối.",
                );
                return;
            }
            Ok(code @ (400 | 404 | 422)) => {
                log_prime_stage_async(&store, &job.account_id, "D3", &format!("client_{code}"))
                    .await;
                emit_prime_done(
                    sink.as_ref(),
                    &job,
                    PrimeNowKind::Error,
                    format!("Không thể Prime now: Yêu cầu bị từ chối (HTTP {code})."),
                );
                return;
            }
            Ok(code) => {
                log_prime_stage_async(&store, &job.account_id, "D3", &format!("upstream_{code}"))
                    .await;
                runtime.set_cooldown(&job.account_id, 60);
                emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
                emit_prime_done(
                    sink.as_ref(),
                    &job,
                    PrimeNowKind::Error,
                    format!("Không thể Prime now: Lỗi upstream (HTTP {code})."),
                );
                return;
            }
            Err(err) => {
                log_prime_stage_async(&store, &job.account_id, "D3", &err).await;
                runtime.set_cooldown(&job.account_id, 60);
                emit_latest_snapshot_and_tray_async(&store, &runtime, sink.as_ref()).await;
                emit_prime_done(
                    sink.as_ref(),
                    &job,
                    PrimeNowKind::Error,
                    "Không thể Prime now: Mất kết nối upstream.",
                );
                return;
            }
        }
    }

    // D4: Poll up to 12 times x 10s under 125s wall-clock budget
    let started = Instant::now();
    let mut previous_future_epoch: Option<i64> = None;
    let mut confirmed = false;

    for poll in 0..timing.max_polls {
        if poll > 0 {
            if started.elapsed() + timing.poll_delay >= timing.wall_budget {
                break;
            }
            tokio::time::sleep(timing.poll_delay).await;
        }
        if started.elapsed() >= timing.wall_budget {
            break;
        }

        let Some(curr_auth) = read_codex_auth_info_async(&job.config_dir).await else {
            persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Thiếu auth.json khi xác nhận.",
            );
            return;
        };
        let Some(mut curr_token) = curr_auth.access_token.clone() else {
            persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
            emit_prime_done(
                sink.as_ref(),
                &job,
                PrimeNowKind::Error,
                "Không thể Prime now: Thiếu access token khi xác nhận.",
            );
            return;
        };

        let mut poll_res = fetch_wham_usage_once(
            &usage_client,
            &runtime.endpoints.wham_usage_url,
            &curr_token,
            curr_auth.account_id.as_deref(),
        )
        .await;

        if matches!(poll_res, Ok((401, _))) && !job.is_default && job.auto_refresh_codex_oauth {
            let res = run_isolated_refresh(
                &store,
                &runtime,
                &locks,
                sink.as_ref(),
                IsolatedRefreshJob {
                    account_id: job.account_id.clone(),
                    config_dir: job.config_dir.clone(),
                    is_default: job.is_default,
                    reason: RefreshReason::Reactive401,
                    known_last_refresh: curr_auth.last_refresh.clone(),
                },
            )
            .await;
            match res.status {
                IsolatedRefreshStatus::Refreshed | IsolatedRefreshStatus::AlreadyFresh => {
                    if let Some(fresh_auth) = read_codex_auth_info_async(&job.config_dir).await {
                        if let Some(ref t) = fresh_auth.access_token {
                            curr_token = t.clone();
                            poll_res = fetch_wham_usage_once(
                                &usage_client,
                                &runtime.endpoints.wham_usage_url,
                                &curr_token,
                                fresh_auth.account_id.as_deref(),
                            )
                            .await;
                        }
                    }
                }
                IsolatedRefreshStatus::NeedsLogin | IsolatedRefreshStatus::SkippedDefault => {
                    log_prime_stage_async(&store, &job.account_id, "D4", "needs_login").await;
                    emit_prime_done(
                        sink.as_ref(),
                        &job,
                        PrimeNowKind::Error,
                        "Không thể Prime now: Phiên hết hạn khi xác nhận.",
                    );
                    return;
                }
                IsolatedRefreshStatus::TransientError => {
                    log_prime_stage_async(&store, &job.account_id, "D4", "refresh_transient")
                        .await;
                    continue;
                }
            }
        }

        match poll_res {
            Ok((401 | 403, _)) => {
                log_prime_stage_async(&store, &job.account_id, "D4", "auth_rejected").await;
                persist_codex_needs_login(&store, &runtime, sink.as_ref(), &job.account_id).await;
                emit_prime_done(
                    sink.as_ref(),
                    &job,
                    PrimeNowKind::Error,
                    "Không thể Prime now: Xác thực bị từ chối khi xác nhận.",
                );
                return;
            }
            Ok((code, _)) if !(200..300).contains(&code) => {
                // 429 or 5xx: tolerate and continue within 125s wall-clock budget
                log_prime_stage_async(
                    &store,
                    &job.account_id,
                    "D4",
                    &format!("transient_http_{code}"),
                )
                .await;
            }
            Err(e) => {
                log_prime_stage_async(&store, &job.account_id, "D4", &format!("transient_{e}"))
                    .await;
            }
            Ok((_, Some(val))) => {
                let poll_now = Utc::now();
                if let Ok(q) = parse_codex_wham_usage(&val, poll_now) {
                    if classify_five_hour_window(&q.five_hour, poll_now)
                        == PrimeWindowClass::Anchored
                    {
                        log_prime_stage_async(&store, &job.account_id, "D4", "confirmed_anchored")
                            .await;
                        confirmed = true;
                        break;
                    }
                    if let Some(epoch) = q
                        .five_hour
                        .reset_at
                        .as_deref()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .filter(|dt| *dt > poll_now)
                        .map(|dt| dt.timestamp())
                    {
                        if previous_future_epoch == Some(epoch) {
                            log_prime_stage_async(
                                &store,
                                &job.account_id,
                                "D4",
                                "confirmed_stable_reset",
                            )
                            .await;
                            confirmed = true;
                            break;
                        }
                        previous_future_epoch = Some(epoch);
                    }
                }
            }
            Ok((_, None)) => {}
        }
    }

    let _ = run_quota_tick(
        &store,
        &runtime,
        &locks,
        sink.as_ref(),
        &agy_backend,
        WorkerQuotaTickPayload {
            tool_id: Some(ToolId::Codex),
            account_id: Some(job.account_id.clone()),
            trigger: QuotaTrigger::PrimeConfirm,
            force: true,
            discover_models: false,
        },
    )
    .await;

    if confirmed {
        emit_prime_done(
            sink.as_ref(),
            &job,
            PrimeNowKind::Success,
            format!("Đã mở cửa sổ 5 giờ mới thành công cho {}.", job.account_name),
        );
    } else {
        log_prime_stage_async(
            &store,
            &job.account_id,
            "D4",
            "unconfirmed_budget_elapsed",
        )
        .await;
        emit_prime_done(
            sink.as_ref(),
            &job,
            PrimeNowKind::Info,
            "Đã gửi lượt kích hoạt nhưng chưa xác nhận được mốc reset mới sau 125 giây; hãy làm mới lại sau ít phút.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AccountState, AppSnapshot, StoredCodexAccount};
    use crate::quota::RealAgyCliBackend;
    use crate::store::StoredState;
    use axum::response::IntoResponse;
    use axum::{routing::{get, post}, Json, Router};
    use chrono::Duration as ChronoDuration;
    use std::sync::atomic::{AtomicUsize, Ordering as StdOrdering};
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[derive(Default)]
    struct TestSink {
        prime_events: StdMutex<Vec<PrimeNowDoneEvent>>,
        snapshots: StdMutex<Vec<AppSnapshot>>,
    }

    impl AppEventSink for TestSink {
        fn emit_snapshot_changed(&self, snapshot: &AppSnapshot) {
            self.snapshots.lock().unwrap().push(snapshot.clone());
        }
        fn emit_auto_switched(&self, _event: &crate::models::FailoverEvent) {}
        fn emit_prime_now_done(&self, event: &PrimeNowDoneEvent) {
            self.prime_events.lock().unwrap().push(event.clone());
        }
        fn emit_codex_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _event: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _event: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    #[test]
    fn classifies_primeable_ambiguous_and_anchored_windows() {
        let now = Utc::now();
        let primeable_full = QuotaWindow {
            label: "5h".into(),
            remaining_pct: Some(100.0),
            reset_at: Some((now + ChronoDuration::seconds(5000)).to_rfc3339()),
        };
        assert_eq!(
            classify_five_hour_window(&primeable_full, now),
            PrimeWindowClass::Primeable
        );

        let primeable_null = QuotaWindow {
            label: "5h".into(),
            remaining_pct: Some(50.0),
            reset_at: None,
        };
        assert_eq!(
            classify_five_hour_window(&primeable_null, now),
            PrimeWindowClass::Primeable
        );

        let ambiguous = QuotaWindow {
            label: "5h".into(),
            remaining_pct: Some(98.0),
            reset_at: Some((now + ChronoDuration::seconds(18_000)).to_rfc3339()),
        };
        assert_eq!(
            classify_five_hour_window(&ambiguous, now),
            PrimeWindowClass::Ambiguous
        );

        let anchored = QuotaWindow {
            label: "5h".into(),
            remaining_pct: Some(90.0),
            reset_at: Some((now + ChronoDuration::seconds(14_000)).to_rfc3339()),
        };
        assert_eq!(
            classify_five_hour_window(&anchored, now),
            PrimeWindowClass::Anchored
        );
    }

    #[tokio::test]
    async fn d3_400_no_cooldown_and_d4_tolerates_429_5xx_within_budget() {
        let dir = std::env::temp_dir().join(format!("aisw-prime-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_p".into(),
            name: "Prime Slot".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        });
        store.save_state(&state).unwrap();

        let acc_dir = store.account_dir(&ToolId::Codex, "cdx_p").unwrap();
        std::fs::create_dir_all(&acc_dir).unwrap();
        std::fs::write(
            acc_dir.join("auth.json"),
            serde_json::to_vec(&json!({
                "tokens": { "access_token": "tok_prime", "refresh_token": "rt_prime" }
            }))
            .unwrap(),
        )
        .unwrap();

        let d3_status = Arc::new(AtomicUsize::new(400));
        let d4_calls = Arc::new(AtomicUsize::new(0));
        let d3_status_srv = Arc::clone(&d3_status);
        let d4_calls_srv = Arc::clone(&d4_calls);

        let mock_app = Router::new()
            .route(
                "/backend-api/codex/responses",
                post(move || {
                    let st = Arc::clone(&d3_status_srv);
                    async move {
                        let code = st.load(StdOrdering::Acquire);
                        if code == 200 {
                            (
                                axum::http::StatusCode::OK,
                                "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"ok\"}}\n\ndata: [DONE]\n\n",
                            )
                        } else {
                            (axum::http::StatusCode::BAD_REQUEST, "bad model")
                        }
                    }
                }),
            )
            .route(
                "/backend-api/wham/usage",
                get(move || {
                    let calls = Arc::clone(&d4_calls_srv);
                    async move {
                        let idx = calls.fetch_add(1, StdOrdering::AcqRel);
                        let now = Utc::now().timestamp();
                        match idx {
                            // D2: Primeable (used_percent = 0 -> remaining = 100)
                            0 => (
                                axum::http::StatusCode::OK,
                                Json(json!({
                                    "rate_limit": { "primary_window": { "used_percent": 0.0, "limit_window_seconds": 18000, "reset_at": now } }
                                })),
                            )
                                .into_response(),
                            // D4 poll 0: 429 (tolerated!)
                            1 => (axum::http::StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response(),
                            // D4 poll 1: 502 (tolerated!)
                            2 => (axum::http::StatusCode::BAD_GATEWAY, "upstream err").into_response(),
                            // D4 poll 2 & PrimeConfirm WRK-01: Anchored! (now + 10000)
                            _ => (
                                axum::http::StatusCode::OK,
                                Json(json!({
                                    "rate_limit": { "primary_window": { "used_percent": 1.0, "limit_window_seconds": 18000, "reset_at": now + 10_000 } }
                                })),
                            )
                                .into_response(),
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let mut runtime = ProxyRuntimeState::from_stored(&state, "aisw_test123456".into());
        runtime.endpoints.codex_responses_url =
            format!("http://127.0.0.1:{port}/backend-api/codex/responses");
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/backend-api/wham/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let sink = Arc::new(TestSink::default());
        let agy_backend: Arc<dyn AgyCliBackend> = Arc::new(RealAgyCliBackend);

        let fast_timing = PrimeTimingConfig {
            poll_delay: Duration::from_millis(10),
            max_polls: 6,
            wall_budget: Duration::from_secs(5),
        };

        // 1. D3 returns 400 -> error event, NO cooldown, NO needs-login
        let guard1 = PrimeLockGuard::try_acquire(Arc::clone(&locks), "cdx_p").unwrap();
        run_prime_now_job(
            guard1,
            PrimeJobDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::clone(&locks),
                sink: sink.clone(),
                agy_backend: Arc::clone(&agy_backend),
            },
            PrimeNowJob {
                account_id: "cdx_p".into(),
                account_name: "Prime Slot".into(),
                config_dir: acc_dir.clone(),
                is_default: false,
                auto_refresh_codex_oauth: true,
            },
            fast_timing,
        )
        .await;
        assert!(runtime.cooldowns.lock().unwrap().is_empty());
        assert_eq!(
            store.load_state_resilient().unwrap().state.codex_accounts[0].state,
            AccountState::Idle
        );
        assert_eq!(sink.prime_events.lock().unwrap()[0].kind, PrimeNowKind::Error);

        // 2. D3 returns 200 OK; D4 tolerates 429 & 502 then confirms Anchored -> Success!
        d4_calls.store(0, StdOrdering::Release);
        d3_status.store(200, StdOrdering::Release);
        let guard2 = PrimeLockGuard::try_acquire(Arc::clone(&locks), "cdx_p").unwrap();
        run_prime_now_job(
            guard2,
            PrimeJobDeps {
                store: store.clone(),
                runtime: Arc::clone(&runtime),
                locks: Arc::clone(&locks),
                sink: sink.clone(),
                agy_backend,
            },
            PrimeNowJob {
                account_id: "cdx_p".into(),
                account_name: "Prime Slot".into(),
                config_dir: acc_dir,
                is_default: false,
                auto_refresh_codex_oauth: true,
            },
            fast_timing,
        )
        .await;
        let events = sink.prime_events.lock().unwrap();
        assert_eq!(events.last().unwrap().kind, PrimeNowKind::Success);
        let log_txt = std::fs::read_to_string(store.auto_prime_log_path()).unwrap();
        assert!(log_txt.contains("D4 | transient_http_429"));
        assert!(log_txt.contains("D4 | transient_http_502"));
        assert!(log_txt.contains("D4 | confirmed_anchored"));
        assert!(!log_txt.contains("tok_prime"));

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
