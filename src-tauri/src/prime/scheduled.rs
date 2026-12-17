use super::{read_codex_auth_info_async, send_prime_prompt, PrimeLockGuard, PrimeTimingConfig};
use crate::app_state::AppController;
use crate::models::ops::{OpsArea, RecoveryState, RunReason};
use crate::models::{AccountState, ErrorPayload, QuotaInfo, ToolId};
use crate::ops_store::{storage_error, WakeupJob, WakeupOutcome};
use crate::quota::{run_quota_tick, QuotaTrigger, SingleRefreshStatus, WorkerQuotaTickPayload};
use crate::runtime::{build_no_redirect_http_client, resolve_codex_config_dir};
use crate::store::StoredState;
use chrono::{DateTime, Utc};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(crate) struct ScheduledTiming {
    pub total: Duration,
    pub send: Duration,
    pub verify: PrimeTimingConfig,
    pub sample: fn() -> (u64, Option<bool>),
}

impl Default for ScheduledTiming {
    fn default() -> Self {
        Self {
            total: Duration::from_secs(180),
            send: Duration::from_secs(60),
            verify: PrimeTimingConfig::default(),
            sample: crate::recovery::scheduler_sample,
        }
    }
}

#[derive(Clone, Copy)]
struct Boundary {
    at: DateTime<Utc>,
    awake_ms: u64,
    interruption: u64,
}
impl Boundary {
    fn capture(controller: &AppController, sample: fn() -> (u64, Option<bool>)) -> Self {
        Self {
            at: Utc::now(),
            awake_ms: sample().0,
            interruption: controller.recovery.interruption_epoch(),
        }
    }
    fn interrupted(&self, controller: &AppController, sample: fn() -> (u64, Option<bool>)) -> bool {
        let (awake, online) = sample();
        let elapsed = (Utc::now() - self.at).num_milliseconds();
        !online.unwrap_or_else(|| controller.recovery.is_online())
            || controller.recovery.interruption_epoch() != self.interruption
            || elapsed < 0
            || (elapsed as u64).abs_diff(awake.saturating_sub(self.awake_ms)) > 1_000
    }
}

fn blocked(controller: &AppController, state: &StoredState, id: &str) -> Option<RunReason> {
    if !controller.recovery.is_online() {
        return Some(RunReason::Interrupted);
    }
    if matches!(
        *controller
            .ops
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
        RecoveryState::Checking | RecoveryState::Degraded
    ) {
        return Some(RunReason::Recovery);
    }
    let Some(account) = state.codex_accounts.iter().find(|account| account.id == id) else {
        return Some(RunReason::Removed);
    };
    if controller.runtime.is_running() && controller.runtime.serving_id().as_deref() == Some(id) {
        return Some(RunReason::Serving);
    }
    if !account.pool_enabled {
        return Some(RunReason::Paused);
    }
    if account.state == AccountState::NeedsLogin {
        return Some(RunReason::Login);
    }
    if account
        .weekly_lock
        .as_ref()
        .is_some_and(|lock| lock.enabled && lock.locked)
    {
        return Some(RunReason::Locked);
    }
    let now = Utc::now();
    if controller
        .runtime
        .cooldowns
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .is_some_and(|until| *until > now)
        || account
            .quota
            .as_ref()
            .and_then(|quota| quota.rate_limited_until.as_deref())
            .and_then(|raw| raw.parse::<DateTime<Utc>>().ok())
            .is_some_and(|until| until > now)
    {
        return Some(RunReason::Cooldown);
    }
    if controller
        .runtime
        .errored_until
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .is_some_and(|until| *until > now)
    {
        return Some(RunReason::Unknown);
    }
    None
}

fn primeability(controller: &AppController, quota: &QuotaInfo) -> Option<RunReason> {
    if quota.error.is_some() {
        return Some(RunReason::Unknown);
    }
    let (Some(five), Some(weekly)) = (quota.five_hour.remaining_pct, quota.weekly.remaining_pct)
    else {
        return Some(RunReason::Unknown);
    };
    let threshold = controller
        .runtime
        .failover_remaining_pct
        .load(std::sync::atomic::Ordering::Acquire);
    if weekly <= 0.0 || five <= f64::from(threshold) {
        return Some(RunReason::Exhausted);
    }
    if five == 100.0 {
        return None;
    }
    match quota
        .five_hour
        .reset_at
        .as_deref()
        .and_then(|raw| raw.parse::<DateTime<Utc>>().ok())
    {
        Some(reset) if reset <= Utc::now() => None,
        Some(_) => Some(RunReason::Active),
        None => Some(RunReason::Unknown),
    }
}

async fn state(controller: &AppController) -> Result<StoredState, ErrorPayload> {
    let store = controller.store.clone();
    tokio::task::spawn_blocking(move || store.load_state_resilient().map(|outcome| outcome.state))
        .await
        .map_err(|_| storage_error())?
        .map_err(|_| storage_error())
}

fn changed(controller: &AppController) {
    controller.ops.changed(
        OpsArea::Today,
        controller.sink.clone(),
        controller.runtime.clone(),
    );
}

async fn read_quota(
    controller: &AppController,
    id: &str,
) -> Result<SingleRefreshStatus, ErrorPayload> {
    run_quota_tick(
        &controller.store,
        &controller.runtime,
        &controller.locks,
        controller.sink.as_ref(),
        &controller.agy_backend,
        WorkerQuotaTickPayload {
            tool_id: Some(ToolId::Codex),
            account_id: Some(id.into()),
            trigger: QuotaTrigger::ScheduledPrime,
            force: false,
            discover_models: false,
        },
    )
    .await
}

fn fresh_quota<'a>(
    state: &'a StoredState,
    id: &str,
    since: DateTime<Utc>,
) -> Option<&'a QuotaInfo> {
    state
        .codex_accounts
        .iter()
        .find(|account| account.id == id)?
        .quota
        .as_ref()
        .filter(|quota| {
            quota.error.is_none()
                && quota
                    .updated_at
                    .as_deref()
                    .and_then(|raw| raw.parse::<DateTime<Utc>>().ok())
                    .is_some_and(|at| at >= since)
        })
}

async fn inner(
    controller: Arc<AppController>,
    queued: &WakeupJob,
    timing: ScheduledTiming,
) -> Result<Option<WakeupOutcome>, ErrorPayload> {
    let db = controller.ops.db.clone().ok_or_else(storage_error)?;
    let id = queued.run.id.clone();
    let accounts = crate::ops::account_ids(&state(&controller).await?);
    let begin_db = db.clone();
    let begin_id = id.clone();
    let Some(job) = tokio::task::spawn_blocking(move || {
        begin_db.begin_wakeup(&begin_id, &accounts, Utc::now())
    })
    .await
    .map_err(|_| storage_error())??
    else {
        return Ok(None);
    };
    changed(&controller);
    let boundary = Boundary::capture(&controller, timing.sample);
    let initial = state(&controller).await?;
    if let Some(reason) = blocked(&controller, &initial, &job.run.account_id) {
        return Ok(Some(WakeupOutcome::Skipped(reason)));
    }
    let account = initial
        .codex_accounts
        .iter()
        .find(|account| account.id == job.run.account_id)
        .ok_or_else(storage_error)?;
    let config_dir = resolve_codex_config_dir(&controller.store, &initial, account)?;
    let read_at = Utc::now();
    let reading = read_quota(&controller, &job.run.account_id).await?;
    if boundary.interrupted(&controller, timing.sample) {
        return Ok(Some(WakeupOutcome::Skipped(RunReason::Interrupted)));
    }
    match reading {
        SingleRefreshStatus::SessionLost => {
            return Ok(Some(WakeupOutcome::Skipped(RunReason::Login)))
        }
        SingleRefreshStatus::TemporaryError(_) => return Ok(Some(WakeupOutcome::PreflightFailed)),
        SingleRefreshStatus::Success => {}
    }
    let latest = state(&controller).await?;
    if let Some(reason) = blocked(&controller, &latest, &job.run.account_id) {
        return Ok(Some(WakeupOutcome::Skipped(reason)));
    }
    let Some(before) = fresh_quota(&latest, &job.run.account_id, read_at).cloned() else {
        return Ok(Some(WakeupOutcome::Skipped(RunReason::Unknown)));
    };
    if let Some(reason) = primeability(&controller, &before) {
        return Ok(Some(WakeupOutcome::Skipped(reason)));
    }
    let Some(auth) = read_codex_auth_info_async(&config_dir).await else {
        return Ok(Some(WakeupOutcome::Skipped(RunReason::Login)));
    };
    let Some(token) = auth.access_token.as_deref() else {
        return Ok(Some(WakeupOutcome::Skipped(RunReason::Login)));
    };
    if boundary.interrupted(&controller, timing.sample) {
        return Ok(Some(WakeupOutcome::Skipped(RunReason::Interrupted)));
    }
    let client = build_no_redirect_http_client(Duration::from_secs(15), timing.send)?;
    let _accounts_guard = controller.ops_account_lock.lock().await;
    let claim_controller = controller.clone();
    let claim_id = id.clone();
    let account_id = job.run.account_id.clone();
    let claim_config = config_dir.clone();
    let (claimed, skip_reason) = tokio::task::spawn_blocking(move || {
        claim_controller
            .store
            .inspect_state(|current| {
                if boundary.interrupted(&claim_controller, timing.sample) {
                    return Ok((false, Some(RunReason::Interrupted)));
                }
                if let Some(reason) = blocked(&claim_controller, current, &account_id) {
                    return Ok((false, Some(reason)));
                }
                let Some(quota) = fresh_quota(current, &account_id, read_at) else {
                    return Ok((false, Some(RunReason::Unknown)));
                };
                if let Some(reason) = primeability(&claim_controller, quota) {
                    return Ok((false, Some(reason)));
                }
                let Some(account) = current
                    .codex_accounts
                    .iter()
                    .find(|account| account.id == account_id)
                else {
                    return Ok((false, Some(RunReason::Removed)));
                };
                if resolve_codex_config_dir(&claim_controller.store, current, account)?
                    != claim_config
                {
                    return Ok((false, Some(RunReason::Changed)));
                }
                claim_controller
                    .ops
                    .db
                    .as_ref()
                    .ok_or_else(storage_error)?
                    .claim_wakeup(&claim_id, &crate::ops::account_ids(current), Utc::now())
                    .map(|claimed| (claimed, None))
            })
            .map_err(|_| storage_error())?
    })
    .await
    .map_err(|_| storage_error())??;
    drop(_accounts_guard);
    if !claimed {
        return Ok(Some(WakeupOutcome::Skipped(
            skip_reason.unwrap_or(RunReason::Changed),
        )));
    }
    changed(&controller);
    let sent_db = db.clone();
    let sent_id = id.clone();
    if !tokio::task::spawn_blocking(move || sent_db.mark_wakeup_sent(&sent_id, Utc::now()))
        .await
        .map_err(|_| storage_error())??
    {
        return Ok(Some(WakeupOutcome::Unconfirmed));
    }
    if boundary.interrupted(&controller, timing.sample) {
        return Ok(Some(WakeupOutcome::Unconfirmed));
    }
    let sent = tokio::time::timeout(
        timing.send,
        send_prime_prompt(
            &client,
            &controller.runtime.endpoints.codex_responses_url,
            token,
            auth.account_id.as_deref(),
        ),
    )
    .await;
    if boundary.interrupted(&controller, timing.sample) {
        return Ok(Some(WakeupOutcome::Unconfirmed));
    }
    match sent {
        Ok(Ok(200..=299)) => {}
        Ok(Ok(_)) => return Ok(Some(WakeupOutcome::HttpFailed)),
        _ => return Ok(Some(WakeupOutcome::Unconfirmed)),
    }
    let verify_db = db.clone();
    let verify_id = id.clone();
    if !tokio::task::spawn_blocking(move || verify_db.verify_wakeup(&verify_id))
        .await
        .map_err(|_| storage_error())??
    {
        return Ok(Some(WakeupOutcome::Unconfirmed));
    }
    changed(&controller);
    let started = Instant::now();
    let verify = async {
        for poll in 0..timing.verify.max_polls {
            if poll != 0 {
                tokio::time::sleep(timing.verify.poll_delay).await;
            }
            if boundary.interrupted(&controller, timing.sample) {
                return Ok(WakeupOutcome::Unconfirmed);
            }
            let read_at = Utc::now();
            let reading = read_quota(&controller, &job.run.account_id).await;
            if boundary.interrupted(&controller, timing.sample) {
                return Ok(WakeupOutcome::Unconfirmed);
            }
            if !matches!(reading, Ok(SingleRefreshStatus::Success)) {
                continue;
            }
            let current = state(&controller).await?;
            if boundary.interrupted(&controller, timing.sample) {
                return Ok(WakeupOutcome::Unconfirmed);
            }
            let Some(account) = current
                .codex_accounts
                .iter()
                .find(|account| account.id == job.run.account_id)
            else {
                return Ok(WakeupOutcome::Unconfirmed);
            };
            if resolve_codex_config_dir(&controller.store, &current, account)? != config_dir {
                return Ok(WakeupOutcome::Unconfirmed);
            }
            let Some(after) = fresh_quota(&current, &job.run.account_id, read_at) else {
                continue;
            };
            let reset = after
                .five_hour
                .reset_at
                .as_deref()
                .and_then(|raw| raw.parse::<DateTime<Utc>>().ok());
            if reset.is_some_and(|reset| reset > Utc::now())
                && after.five_hour.reset_at != before.five_hour.reset_at
                && after
                    .five_hour
                    .remaining_pct
                    .is_some_and(|remaining| remaining < 100.0)
            {
                return Ok::<_, ErrorPayload>(WakeupOutcome::Confirmed);
            }
        }
        Ok(WakeupOutcome::Unconfirmed)
    };
    let remaining = timing.verify.wall_budget.saturating_sub(started.elapsed());
    Ok(Some(
        tokio::time::timeout(remaining, verify)
            .await
            .unwrap_or(Ok(WakeupOutcome::Unconfirmed))?,
    ))
}

pub(crate) async fn execute(
    controller: Arc<AppController>,
    job: WakeupJob,
    timing: ScheduledTiming,
) {
    let Some(db) = controller.ops.db.clone() else {
        return;
    };
    let mut shutdown = controller.runtime.subscribe_shutdown();
    let boundary = Boundary::capture(&controller, timing.sample);
    let guard = PrimeLockGuard::try_acquire(controller.locks.clone(), &job.run.account_id);
    let result = if guard.is_err() {
        Some(WakeupOutcome::Skipped(RunReason::Busy))
    } else if *shutdown.borrow() {
        None
    } else {
        tokio::select! { biased;
            _=shutdown.changed()=>None,
            result=tokio::time::timeout(timing.total, inner(controller.clone(), &job, timing))=>match result { Ok(Ok(outcome))=>outcome, _=>None },
        }
    };
    let id = job.run.id;
    let settling = controller.clone();
    let _ = tokio::task::spawn_blocking(move || {
        settling.recovery.with_interruption_fence(|| {
            let interrupted = *settling.runtime.subscribe_shutdown().borrow()
                || boundary.interrupted(&settling, timing.sample);
            if interrupted {
                return db.settle_abandoned_wakeup(&id, false, Utc::now());
            }
            match result {
                Some(outcome) => db.finish_wakeup(&id, outcome, Utc::now()),
                None => db.settle_abandoned_wakeup(&id, true, Utc::now()),
            }
        })
    })
    .await;
    drop(guard);
    crate::alerts::refresh(&controller).await;
    controller.ops.changed(
        OpsArea::Today,
        controller.sink.clone(),
        controller.runtime.clone(),
    );
}

#[cfg(test)]
mod tests;
