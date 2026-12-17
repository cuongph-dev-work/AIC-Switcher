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
}

impl OccurrencePlanner {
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
