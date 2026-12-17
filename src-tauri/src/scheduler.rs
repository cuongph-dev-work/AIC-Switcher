use crate::models::ErrorPayload;
use crate::ops_store::storage_error;
use crate::ops_store::{RunCandidate, ScheduleSnapshot};
use chrono::{
    DateTime, Datelike, Duration, LocalResult, NaiveDateTime, NaiveTime, Offset, TimeZone, Utc,
};

pub struct SchedulerClock {
    pub at: DateTime<Utc>,
    pub awake_ms: u64,
    pub interruption: u64,
    pub online: bool,
}

#[derive(Default)]
pub struct OccurrencePlanner {
    previous: Option<(SchedulerClock, i32)>,
    continuous_since: Option<DateTime<Utc>>,
    interrupted: bool,
}

impl OccurrencePlanner {
    pub fn continuity_lost(&self) -> bool {
        self.interrupted
    }
    pub fn plan<T: TimeZone>(
        &mut self,
        schedule: &ScheduleSnapshot,
        clock: SchedulerClock,
        zone: &T,
    ) -> Result<Vec<RunCandidate>, ErrorPayload> {
        let continuous = self.previous.as_ref().is_some_and(|(previous, offset)| {
            let elapsed = (clock.at - previous.at).num_milliseconds();
            let awake = clock.awake_ms.saturating_sub(previous.awake_ms);
            elapsed >= 0
                && clock.awake_ms >= previous.awake_ms
                && awake <= 61_000
                && (elapsed as u64).abs_diff(awake) <= 1_000
                && clock.interruption == previous.interruption
                && clock.online
                && previous.online
                && zone
                    .offset_from_utc_datetime(&previous.at.naive_utc())
                    .fix()
                    .local_minus_utc()
                    == *offset
        });
        self.interrupted = self.previous.is_some() && !continuous;
        if !continuous {
            self.continuous_since = Some(clock.at);
        }
        let since = self.continuous_since.unwrap_or(clock.at);
        let local = clock.at.with_timezone(zone);
        let date = local.date_naive();
        let weekday = date.weekday().number_from_monday() as u8;
        let mut result = Vec::new();
        for version in &schedule.rules {
            let rule = &version.rule;
            if !rule.enabled || !rule.days.contains(&weekday) {
                continue;
            }
            let time =
                NaiveTime::parse_from_str(&rule.time, "%H:%M").map_err(|_| storage_error())?;
            let (due_at, missing) = first_instant(date.and_time(time), zone)?;
            if due_at > clock.at || version.effective_from > due_at {
                continue;
            }
            let missed = missing
                || !clock.online
                || due_at <= since
                || clock.at - due_at >= Duration::minutes(1);
            result.push(RunCandidate {
                revision: schedule.revision,
                rule_id: rule.id.clone(),
                due_at,
                local_date: date,
                missed,
            });
        }
        self.previous = Some((clock, local.offset().fix().local_minus_utc()));
        result.sort_by(|a, b| {
            a.due_at
                .cmp(&b.due_at)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        Ok(result)
    }
}

pub(crate) async fn run(controller: std::sync::Arc<crate::app_state::AppController>) {
    let sampling = controller.clone();
    run_with_clock(
        controller,
        chrono::Local,
        move || {
            let (awake_ms, online) = crate::recovery::scheduler_sample();
            SchedulerClock {
                at: Utc::now(),
                awake_ms,
                interruption: sampling.recovery.interruption_epoch(),
                online: online.unwrap_or_else(|| sampling.recovery.is_online()),
            }
        },
        Default::default(),
    )
    .await;
}

pub(crate) async fn run_with_clock<T: TimeZone, F: FnMut() -> SchedulerClock>(
    controller: std::sync::Arc<crate::app_state::AppController>,
    zone: T,
    mut sample: F,
    timing: crate::prime::scheduled::ScheduledTiming,
) {
    let Some(db) = controller.ops.db.clone() else {
        return;
    };
    let mut shutdown = controller.runtime.subscribe_shutdown();
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(15));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut prepared = controller
        .ops
        .wakeup_ready
        .load(std::sync::atomic::Ordering::Acquire);
    let mut interruption_pending = false;
    let mut planner = OccurrencePlanner::default();
    let mut task = crate::runtime::AbortOnDrop(None);
    loop {
        if *shutdown.borrow() {
            break;
        }
        let finished = if let Some(active) = task.0.as_mut() {
            tokio::select! { biased;
                _=shutdown.changed()=>break,
                _=active=>true,
                _=controller.ops.wakeup.notified()=>false,
                _=crate::platform::system::wait_for_system_event()=>false,
                _=timer.tick()=>false,
            }
        } else {
            tokio::select! { biased;
                _=shutdown.changed()=>break,
                _=controller.ops.wakeup.notified()=>{},
                _=crate::platform::system::wait_for_system_event()=>{},
                _=timer.tick()=>{},
            }
            false
        };
        if finished {
            task = crate::runtime::AbortOnDrop(None);
        }
        if crate::platform::system::is_sleeping() {
            continue;
        }
        if !prepared {
            let opening = db.clone();
            prepared = matches!(
                tokio::task::spawn_blocking(move || opening.recover_wakeups(Utc::now())).await,
                Ok(Ok(_))
            );
            if !prepared {
                continue;
            }
            controller
                .ops
                .wakeup_ready
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let account_guard = controller.ops_account_lock.lock().await;
        let (store, reading) = (controller.store.clone(), db.clone());
        let current = tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|_| storage_error())?
                .state;
            Ok::<_, ErrorPayload>((state, reading.schedule_snapshot()?))
        })
        .await;
        let mut may_dispatch = false;
        if let Ok(Ok((state, schedule))) = current {
            if let Ok(candidates) = planner.plan(&schedule, sample(), &zone) {
                let writing = db.clone();
                interruption_pending |= planner.continuity_lost();
                let interrupted = interruption_pending;
                let accounts = crate::ops::account_ids(&state);
                let written = tokio::task::spawn_blocking(move || {
                    let now = Utc::now();
                    if interrupted {
                        writing.interrupt_unclaimed(now)?;
                    }
                    for candidate in candidates {
                        writing.insert_occurrence(&candidate, &accounts, now)?;
                    }
                    Ok::<_, ErrorPayload>(())
                })
                .await;
                if matches!(written, Ok(Ok(()))) {
                    interruption_pending = false;
                    may_dispatch = true;
                }
            }
        }
        drop(account_guard);
        if !may_dispatch {
            continue;
        }
        if task.0.is_none() {
            let reading = db.clone();
            if let Ok(Ok(jobs)) =
                tokio::task::spawn_blocking(move || reading.queued_wakeups()).await
            {
                if let Some(job) = jobs.into_iter().next() {
                    task = crate::runtime::AbortOnDrop(Some(tokio::spawn(
                        crate::prime::scheduled::execute(controller.clone(), job, timing),
                    )));
                }
            }
        }
        controller.ops.changed(
            crate::models::ops::OpsArea::Today,
            controller.sink.clone(),
            controller.runtime.clone(),
        );
    }
    task.shutdown(std::time::Duration::from_secs(2)).await;
}

fn first_instant<T: TimeZone>(
    mut local: NaiveDateTime,
    zone: &T,
) -> Result<(DateTime<Utc>, bool), ErrorPayload> {
    for missing_minutes in 0..=1440 {
        match zone.from_local_datetime(&local) {
            LocalResult::Single(instant) => {
                return Ok((instant.with_timezone(&Utc), missing_minutes != 0))
            }
            LocalResult::Ambiguous(first, second) => {
                return Ok((
                    first.with_timezone(&Utc).min(second.with_timezone(&Utc)),
                    missing_minutes != 0,
                ))
            }
            LocalResult::None => {
                local = local
                    .checked_add_signed(Duration::minutes(1))
                    .ok_or_else(storage_error)?;
            }
        }
    }
    Err(storage_error())
}

#[cfg(test)]
mod tests;
