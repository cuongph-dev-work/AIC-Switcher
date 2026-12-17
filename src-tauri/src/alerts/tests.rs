use super::*;

fn day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 17).unwrap()
}
fn login(account: &str) -> AlertSpec {
    AlertSpec {
        kind: AlertKind::Login,
        account_id: Some(account.into()),
        run_id: None,
        action: AlertAction::Relogin,
    }
}
fn failed(action: AlertAction) -> AlertSpec {
    AlertSpec {
        kind: AlertKind::WakeFailed,
        account_id: Some("cdx_fake".into()),
        run_id: Some("run-fake".into()),
        action,
    }
}

#[test]
fn alerts_only_notify_new_incidents_and_keep_ids_while_actions_change() {
    let now = Instant::now();
    let mut ledger = AlertLedger::default();
    let mut active = Vec::new();
    let first = ledger.reconcile(&mut active, vec![failed(AlertAction::Retry)], day(), now);
    assert!(first.changed);
    assert_eq!(first.notices.len(), 1);
    let id = active[0].id.clone();
    let repeated = ledger.reconcile(
        &mut active,
        vec![failed(AlertAction::Retry)],
        day(),
        now + Duration::from_secs(1),
    );
    assert!(!repeated.changed);
    assert!(repeated.notices.is_empty());
    let detail = ledger.reconcile(
        &mut active,
        vec![failed(AlertAction::Detail)],
        day(),
        now + Duration::from_secs(2),
    );
    assert!(detail.changed);
    assert!(detail.notices.is_empty());
    assert_eq!(active[0].id, id);
    assert_eq!(active[0].action, AlertAction::Detail);
    ledger.reconcile(&mut active, vec![], day(), now + Duration::from_secs(3));
    assert!(active.is_empty());
}

#[test]
fn alerts_group_throttle_survives_close_reopen_and_has_an_exact_fifteen_minute_boundary() {
    let now = Instant::now();
    let mut ledger = AlertLedger::default();
    let mut active = Vec::new();
    assert_eq!(
        ledger
            .reconcile(
                &mut active,
                vec![login("cdx_a"), login("cdx_b")],
                day(),
                now
            )
            .notices
            .len(),
        2
    );
    let id = active[0].id.clone();
    ledger.reconcile(&mut active, vec![], day(), now + Duration::from_secs(1));
    let reopened = ledger.reconcile(
        &mut active,
        vec![login("cdx_a")],
        day(),
        now + Duration::from_secs(899),
    );
    assert!(reopened.notices.is_empty());
    assert_ne!(active[0].id, id);
    ledger.reconcile(&mut active, vec![], day(), now + Duration::from_secs(899));
    let allowed = ledger.reconcile(
        &mut active,
        vec![login("cdx_a")],
        day(),
        now + NOTIFICATION_INTERVAL,
    );
    assert_eq!(allowed.notices.len(), 1);
}

#[test]
fn alerts_limit_notification_bookkeeping_and_keep_every_active_issue_in_today() {
    let now = Instant::now();
    let desired: Vec<_> = (0..MAX_NOTIFICATION_GROUPS + 1)
        .map(|i| login(&format!("cdx_{i}")))
        .collect();
    let mut ledger = AlertLedger::default();
    let mut active = Vec::new();
    assert_eq!(
        ledger
            .reconcile(&mut active, desired.clone(), day(), now)
            .notices
            .len(),
        MAX_NOTIFICATION_GROUPS
    );
    assert_eq!(active.len(), MAX_NOTIFICATION_GROUPS + 1);
    assert!(ledger
        .reconcile(&mut active, desired, day(), now + Duration::from_secs(1))
        .notices
        .is_empty());
    assert_eq!(ledger.notifications.len(), MAX_NOTIFICATION_GROUPS);
}

use crate::models::ops::{OpsArea, OpsChanged, RetryQuery, Rule, ScheduleWrite, Counter};
use crate::models::{
    AppEventSink, AppSnapshot, FailoverEvent, LoginDoneEvent, NavigateTabEvent,
    PrimeNowDoneEvent, QuotaInfo, QuotaWindow, StoredCodexAccount,
};
use crate::ops::account_ids;
use crate::ops_store::{RunCandidate, WakeupOutcome};
use crate::store::Store;
use chrono::TimeZone;
use std::sync::{Arc, Mutex as StdMutex};

#[derive(Default)]
struct RecordingSink {
    notifications: StdMutex<Vec<(String, AlertKind)>>,
    ops_areas: StdMutex<Vec<OpsArea>>,
}

impl AppEventSink for RecordingSink {
    fn notify_ops_alert(&self, id: &str, kind: AlertKind) {
        self.notifications.lock().unwrap().push((id.to_string(), kind));
    }
    fn emit_ops_changed(&self, event: &OpsChanged) {
        self.ops_areas.lock().unwrap().push(event.area);
    }
    fn emit_snapshot_changed(&self, _: &AppSnapshot) {}
    fn emit_auto_switched(&self, _: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_navigate_tab(&self, _: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

fn codex_slot(id: &str, account_state: AccountState, pool_enabled: bool, five_hour_pct: f64) -> StoredCodexAccount {
    StoredCodexAccount {
        id: id.to_string(),
        name: format!("Slot {id}"),
        email: None,
        plan: Some("Pro".into()),
        is_default: false,
        order: 1,
        state: account_state,
        pool_enabled,
        weekly_lock: None,
        quota: Some(QuotaInfo {
            five_hour: QuotaWindow {
                label: "5-hour left".into(),
                remaining_pct: Some(five_hour_pct),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "Weekly left".into(),
                remaining_pct: Some(80.0),
                reset_at: None,
            },
            antigravity_buckets: None,
            plan: Some("Pro".into()),
            reset_credits_available: None,
            prime_available: Some(false),
            rate_limited_until: None,
            updated_at: Some(Utc::now().to_rfc3339()),
            error: None,
        }),
        last_used_at: None,
    }
}

#[tokio::test]
async fn alerts_priority_suppresses_pool_empty_for_login_and_degraded_recovery() {
    let root = std::env::temp_dir().join(format!("aisw-alerts-prio-{}", uuid::Uuid::new_v4()));
    let store = Store::for_test(root.clone()).unwrap();
    let sink = Arc::new(RecordingSink::default());
    let ctrl = AppController::new(store, sink.clone());

    let mut state = StoredState {
        codex_accounts: vec![codex_slot("cdx_login", AccountState::NeedsLogin, true, 0.0)],
        ..Default::default()
    };
    publish(&ctrl, &state, Some(vec![]), day());
    {
        let active = ctrl.ops.alerts.lock().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].kind, AlertKind::Login);
        assert_eq!(active[0].action, AlertAction::Relogin);
    }

    state.codex_accounts = vec![codex_slot("cdx_exhausted", AccountState::Exhausted, true, 0.0)];
    set_recovery(&ctrl, RecoveryState::Degraded);
    publish(&ctrl, &state, Some(vec![]), day());
    {
        let active = ctrl.ops.alerts.lock().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].kind, AlertKind::Recovery);
        assert_eq!(active[0].action, AlertAction::Diagnose);
    }

    set_recovery(&ctrl, RecoveryState::Restored);
    publish(&ctrl, &state, Some(vec![]), day());
    {
        let active = ctrl.ops.alerts.lock().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].kind, AlertKind::PoolEmpty);
        assert_eq!(active[0].action, AlertAction::Pool);
    }

    state.codex_accounts = vec![codex_slot("cdx_paused", AccountState::Exhausted, false, 0.0)];
    publish(&ctrl, &state, Some(vec![]), day());
    assert!(ctrl.ops.alerts.lock().unwrap().is_empty());

    drop(ctrl);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn alerts_wakeup_retry_closes_alert_and_midnight_closes_yesterday_alert_while_keeping_retryable_run() {
    let root = std::env::temp_dir().join(format!("aisw-alerts-wake-{}", uuid::Uuid::new_v4()));
    let store = Store::for_test(root.clone()).unwrap();
    let state = StoredState {
        codex_accounts: vec![
            codex_slot("cdx_one", AccountState::Idle, true, 100.0),
            codex_slot("cdx_two", AccountState::Idle, true, 100.0),
        ],
        ..Default::default()
    };
    store.save_state(&state).unwrap();

    let sink = Arc::new(RecordingSink::default());
    let ctrl = AppController::new(store.clone(), sink.clone());
    let db = ctrl.ops.db.as_ref().unwrap();
    let accounts = account_ids(&state);

    // 1. Fixed midnight transition: 2026-12-17 23:59Z failed/preflight read at 2026-12-18 00:02Z.
    let yday = NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
    let today_date = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
    let due_yday = Utc.with_ymd_and_hms(2026, 12, 17, 23, 59, 0).unwrap();
    let after_midnight = Utc.with_ymd_and_hms(2026, 12, 18, 0, 2, 0).unwrap();
    let rule_yday = Rule {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: "cdx_one".into(),
        enabled: true,
        days: vec![4, 5],
        time: "23:59".into(),
    };
    let rule_unconfirmed = Rule {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: "cdx_two".into(),
        enabled: true,
        days: vec![5],
        time: "00:01".into(),
    };
    let sched = db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(0),
                rules: vec![rule_yday.clone(), rule_unconfirmed.clone()],
            },
            &accounts,
            due_yday - chrono::Duration::hours(1),
        )
        .unwrap();
    db.insert_occurrence(
        &RunCandidate {
            revision: sched.revision,
            rule_id: rule_yday.id.clone(),
            due_at: due_yday,
            local_date: yday,
            missed: false,
        },
        &accounts,
        due_yday,
    )
    .unwrap();
    let yday_job = db.queued_wakeups().unwrap().into_iter().next().unwrap();
    db.begin_wakeup(&yday_job.run.id, &accounts, due_yday + chrono::Duration::seconds(5))
        .unwrap();
    assert!(db
        .finish_wakeup(
            &yday_job.run.id,
            WakeupOutcome::PreflightFailed,
            due_yday + chrono::Duration::seconds(10),
        )
        .unwrap());

    let yday_alert_runs = db.alert_runs(yday, &accounts, due_yday + chrono::Duration::seconds(15)).unwrap();
    publish(&ctrl, &state, Some(yday_alert_runs.clone()), yday);
    assert!(ctrl
        .ops
        .alerts
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.kind == AlertKind::WakeFailed && a.action == AlertAction::Retry && a.run_id.as_deref() == Some(&yday_job.run.id)));

    // After midnight, yesterday's alert closes, but day_runs still surfaces the retryable run.
    let due_unconfirmed = Utc.with_ymd_and_hms(2026, 12, 18, 0, 1, 0).unwrap();
    db.insert_occurrence(
        &RunCandidate {
            revision: sched.revision,
            rule_id: rule_unconfirmed.id.clone(),
            due_at: due_unconfirmed,
            local_date: today_date,
            missed: false,
        },
        &accounts,
        due_unconfirmed,
    )
    .unwrap();
    let unconf_job = db.queued_wakeups().unwrap().into_iter().next().unwrap();
    db.begin_wakeup(&unconf_job.run.id, &accounts, due_unconfirmed + chrono::Duration::seconds(1)).unwrap();
    assert!(db.claim_wakeup(&unconf_job.run.id, &accounts, due_unconfirmed + chrono::Duration::seconds(2)).unwrap());
    assert!(db.mark_wakeup_sent(&unconf_job.run.id, due_unconfirmed + chrono::Duration::seconds(3)).unwrap());
    assert!(db.finish_wakeup(&unconf_job.run.id, WakeupOutcome::Unconfirmed, due_unconfirmed + chrono::Duration::seconds(5)).unwrap());

    let today_alert_runs = db.alert_runs(today_date, &accounts, after_midnight).unwrap();
    publish(&ctrl, &state, Some(today_alert_runs), today_date);
    {
        let active = ctrl.ops.alerts.lock().unwrap();
        assert!(!active.iter().any(|a| a.run_id.as_deref() == Some(&yday_job.run.id)));
        assert!(active.iter().any(|a| {
            a.kind == AlertKind::WakeUnknown
                && a.action == AlertAction::Detail
                && a.run_id.as_deref() == Some(&unconf_job.run.id)
        }));
    }
    let midnight_runs = db.runs_for_day(today_date, &accounts, after_midnight).unwrap();
    assert!(midnight_runs
        .iter()
        .any(|r| r.id == yday_job.run.id && r.retryable));

    // 2. Live retry_wakeup immediately closes today's WakeFailed alert.
    let now = Utc::now();
    let live_local = now.with_timezone(&Local);
    let live_day = live_local.date_naive();
    let live_rule = Rule {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: "cdx_one".into(),
        enabled: true,
        days: vec![1, 2, 3, 4, 5, 6, 7],
        time: live_local.format("%H:%M").to_string(),
    };
    let live_sched = db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: sched.revision,
                rules: vec![live_rule.clone()],
            },
            &accounts,
            now - chrono::Duration::hours(1),
        )
        .unwrap();
    db.insert_occurrence(
        &RunCandidate {
            revision: live_sched.revision,
            rule_id: live_rule.id.clone(),
            due_at: now,
            local_date: live_day,
            missed: false,
        },
        &accounts,
        now,
    )
    .unwrap();
    let live_job = db.queued_wakeups().unwrap().into_iter().next().unwrap();
    db.begin_wakeup(&live_job.run.id, &accounts, now).unwrap();
    assert!(db.finish_wakeup(&live_job.run.id, WakeupOutcome::PreflightFailed, now).unwrap());
    refresh(&ctrl).await;
    assert!(ctrl
        .ops
        .alerts
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.kind == AlertKind::WakeFailed && a.run_id.as_deref() == Some(&live_job.run.id)));

    let retried = ctrl.retry_wakeup(RetryQuery { run_id: live_job.run.id.clone() }).await.unwrap();
    assert_eq!(retried.status, RunStatus::Queued);
    assert!(!ctrl
        .ops
        .alerts
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.run_id.as_deref() == Some(&live_job.run.id)));

    // 3. save_schedule (CMD-29) invalidates failed run and immediately clears stale WakeFailed alert in returned TodayView.
    let rule_cancel = Rule {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: "cdx_two".into(),
        enabled: true,
        days: vec![1, 2, 3, 4, 5, 6, 7],
        time: live_local.format("%H:%M").to_string(),
    };
    let sched_cancel = db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: live_sched.revision,
                rules: vec![rule_cancel.clone()],
            },
            &accounts,
            now - chrono::Duration::hours(1),
        )
        .unwrap();
    let cancel_run = db
        .insert_occurrence(
            &RunCandidate {
                revision: sched_cancel.revision,
                rule_id: rule_cancel.id.clone(),
                due_at: now,
                local_date: live_day,
                missed: false,
            },
            &accounts,
            now,
        )
        .unwrap()
        .expect("cancel run inserted");
    db.begin_wakeup(&cancel_run.id, &accounts, now).unwrap();
    assert!(db
        .finish_wakeup(&cancel_run.id, WakeupOutcome::PreflightFailed, now)
        .unwrap());
    refresh(&ctrl).await;
    assert!(ctrl
        .ops
        .alerts
        .lock()
        .unwrap()
        .iter()
        .any(|a| a.kind == AlertKind::WakeFailed && a.run_id.as_deref() == Some(&cancel_run.id)));
    let cleared_view = ctrl
        .save_schedule(ScheduleWrite {
            expected_revision: sched_cancel.revision,
            rules: vec![],
        })
        .await
        .unwrap();
    assert!(!cleared_view
        .alerts
        .iter()
        .any(|a| a.run_id.as_deref() == Some(&cancel_run.id)));
    assert!(cleared_view
        .runs
        .iter()
        .any(|r| r.id == cancel_run.id && r.status == RunStatus::Skipped));

    // 4. visible_alerts hides yesterday's wake alert across midnight even before the 1s tick runs.
    publish(&ctrl, &state, Some(yday_alert_runs), yday);
    let crossed_visible = ctrl.ops.visible_alerts(today_date);
    assert!(crossed_visible.is_empty());

    drop(ctrl);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn alerts_native_toast_copy_never_includes_identifiers_or_secrets() {
    for kind in [
        AlertKind::Login,
        AlertKind::Recovery,
        AlertKind::WakeFailed,
        AlertKind::WakeUnknown,
        AlertKind::PoolEmpty,
    ] {
        let (title, body, hint) = native_toast_copy(kind);
        assert_eq!(title, "AI Switcher");
        assert!(!body.is_empty());
        assert_eq!(hint, "Mở Today để kiểm tra.");
        let joined = format!("{title} {body} {hint}");
        assert!(!joined.contains("cdx_"));
        assert!(!joined.contains("aisw_"));
        assert!(!joined.contains("C:\\"));
        assert!(!joined.contains("http"));
    }
}
