use super::*;
use crate::models::ops::{Counter, Rule};
use crate::ops_store::StoredRule;
use chrono::{Duration, FixedOffset};

fn at(raw: &str) -> DateTime<Utc> {
    raw.parse().unwrap()
}
fn clock(raw: &str, awake_ms: u64, interruption: u64, online: bool) -> SchedulerClock {
    SchedulerClock {
        at: at(raw),
        awake_ms,
        interruption,
        online,
    }
}
fn rules(times: &[&str], day: u8) -> ScheduleSnapshot {
    ScheduleSnapshot {
        revision: Counter(1),
        rules: times
            .iter()
            .map(|time| StoredRule {
                rule: Rule {
                    id: uuid::Uuid::new_v4().to_string(),
                    account_id: "cdx_fake".into(),
                    enabled: true,
                    days: vec![day],
                    time: (*time).into(),
                },
                effective_from: at("2026-01-01T00:00:00Z"),
            })
            .collect(),
    }
}

#[test]
fn scheduler_only_admits_an_enabled_rule_when_running_before_its_minute() {
    let schedule = rules(&["12:00"], 4);
    let mut startup = OccurrencePlanner::default();
    let missed = startup
        .plan(&schedule, clock("2026-12-17T12:00:00Z", 0, 0, true), &Utc)
        .unwrap();
    assert_eq!(missed.len(), 1);
    assert!(missed[0].missed);
    let mut continuous = OccurrencePlanner::default();
    assert!(continuous
        .plan(&schedule, clock("2026-12-17T11:59:45Z", 0, 0, true), &Utc)
        .unwrap()
        .is_empty());
    let due = continuous
        .plan(
            &schedule,
            clock("2026-12-17T12:00:01Z", 16_000, 0, true),
            &Utc,
        )
        .unwrap();
    assert_eq!(due.len(), 1);
    assert!(!due[0].missed);
    let later = continuous
        .plan(
            &schedule,
            clock("2026-12-17T12:00:16Z", 31_000, 0, true),
            &Utc,
        )
        .unwrap();
    assert!(!later[0].missed);
}

#[test]
fn scheduler_sleep_offline_delay_and_clock_change_do_not_replay() {
    let schedule = rules(&["12:00"], 4);
    for (awake, interruption, online) in [
        (1000, 0, true),
        (20_000, 1, true),
        (20_000, 0, false),
        (90_000, 0, true),
    ] {
        let mut planner = OccurrencePlanner::default();
        planner
            .plan(&schedule, clock("2026-12-17T11:59:50Z", 0, 0, true), &Utc)
            .unwrap();
        let missed = planner
            .plan(
                &schedule,
                clock("2026-12-17T12:00:10Z", awake, interruption, online),
                &Utc,
            )
            .unwrap();
        assert_eq!(missed.len(), 1);
        assert!(missed[0].missed);
    }
    let mut schedule = schedule;
    schedule.rules[0].effective_from = at("2026-12-17T12:01:00Z");
    assert!(OccurrencePlanner::default()
        .plan(&schedule, clock("2026-12-17T12:00:10Z", 0, 0, true), &Utc)
        .unwrap()
        .is_empty());
}

#[test]
fn scheduler_dst_gap_is_missed_and_a_valid_next_minute_can_run() {
    let schedule = rules(&["02:30", "03:00"], 7);
    let zone = chrono_tz::America::New_York;
    let mut planner = OccurrencePlanner::default();
    assert!(planner
        .plan(&schedule, clock("2026-03-08T06:59:45Z", 0, 0, true), &zone)
        .unwrap()
        .is_empty());
    let due = planner
        .plan(
            &schedule,
            clock("2026-03-08T07:00:05Z", 20_000, 0, true),
            &zone,
        )
        .unwrap();
    assert_eq!(due.len(), 2);
    let gap = due
        .iter()
        .find(|run| run.rule_id == schedule.rules[0].rule.id)
        .unwrap();
    let valid = due
        .iter()
        .find(|run| run.rule_id == schedule.rules[1].rule.id)
        .unwrap();
    assert_eq!(gap.due_at, at("2026-03-08T07:00:00Z"));
    assert!(gap.missed);
    assert!(!valid.missed);
}

#[test]
fn scheduler_repeated_minute_uses_the_first_utc_instant_only() {
    let schedule = rules(&["01:30"], 7);
    let zone = chrono_tz::America::New_York;
    let mut planner = OccurrencePlanner::default();
    planner
        .plan(&schedule, clock("2026-11-01T05:29:45Z", 0, 0, true), &zone)
        .unwrap();
    let first = planner
        .plan(
            &schedule,
            clock("2026-11-01T05:30:01Z", 16_000, 0, true),
            &zone,
        )
        .unwrap();
    assert!(!first[0].missed);
    let repeated = planner
        .plan(
            &schedule,
            clock("2026-11-01T06:30:01Z", 3_616_000, 0, true),
            &zone,
        )
        .unwrap();
    assert!(repeated[0].missed);
    assert_eq!(first[0].due_at, repeated[0].due_at);
    assert_eq!(first[0].local_date, repeated[0].local_date);
}

#[test]
fn scheduler_timezone_change_recalculates_future_without_sending_past_rules() {
    let schedule = rules(&["14:00", "14:01"], 4);
    let mut planner = OccurrencePlanner::default();
    planner
        .plan(&schedule, clock("2026-12-17T11:59:45Z", 0, 0, true), &Utc)
        .unwrap();
    let zone = FixedOffset::east_opt(7200).unwrap();
    let changed = planner
        .plan(
            &schedule,
            clock("2026-12-17T12:00:01Z", 16_000, 0, true),
            &zone,
        )
        .unwrap();
    assert_eq!(changed.len(), 1);
    assert!(changed[0].missed);
    let future = planner
        .plan(
            &schedule,
            clock("2026-12-17T12:01:01Z", 76_000, 0, true),
            &zone,
        )
        .unwrap();
    assert!(
        !future
            .iter()
            .find(|run| run.rule_id == schedule.rules[1].rule.id)
            .unwrap()
            .missed
    );
    assert_eq!(future[1].due_at, at("2026-12-17T12:01:00Z"));
    assert_eq!(
        future[1].due_at + Duration::minutes(5),
        at("2026-12-17T12:06:00Z")
    );
}
