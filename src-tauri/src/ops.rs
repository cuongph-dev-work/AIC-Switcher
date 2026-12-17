use crate::app_state::AppController;
use crate::models::ops::*;
use crate::models::{AccountState, AppEventSink, ErrorPayload};
use crate::ops_store::{storage_error, OpsStore};
use crate::runtime::{eligible_codex_accounts, ProxyRuntimeState};
use crate::store::{Store, StoredState};
use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveTime, TimeZone, Utc};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub struct OpsRuntime {
    pub(crate) alert_ledger: Mutex<crate::alerts::AlertLedger>,
    pub(crate) alert_refresh_lock: tokio::sync::Mutex<()>,
    pub(crate) wakeup: tokio::sync::Notify,
    pub(crate) wakeup_ready: AtomicBool,
    pub db: Option<Arc<OpsStore>>,
    pub recovery: Mutex<RecoveryState>,
    pub alerts: Mutex<Vec<Alert>>,
    pending: [AtomicBool; 3],
}

pub fn account_ids(state: &StoredState) -> HashSet<String> {
    state.codex_accounts.iter().map(|a| a.id.clone()).collect()
}

impl OpsRuntime {
    pub fn new(store: &Store, state: Option<&StoredState>) -> Self {
        let db = OpsStore::open(store).ok().map(Arc::new);
        if let (Some(db), Some(state)) = (&db, state) {
            let _ = db.reconcile_accounts(&account_ids(state), Utc::now());
        }
        let wakeup_ready = db
            .as_ref()
            .is_some_and(|db| db.recover_wakeups(Utc::now()).is_ok());
        Self {
            alert_ledger: Mutex::new(crate::alerts::AlertLedger::default()),
            alert_refresh_lock: tokio::sync::Mutex::new(()),
            wakeup: tokio::sync::Notify::new(),
            wakeup_ready: AtomicBool::new(wakeup_ready),
            db,
            recovery: Mutex::new(RecoveryState::Idle),
            alerts: Mutex::new(Vec::new()),
            pending: std::array::from_fn(|_| AtomicBool::new(false)),
        }
    }

    pub(crate) fn visible_alerts(&self, date: NaiveDate) -> Vec<Alert> {
        let active = self.alerts.lock().unwrap_or_else(|e| e.into_inner());
        let ledger = self.alert_ledger.lock().unwrap_or_else(|e| e.into_inner());
        if ledger.day == Some(date) {
            active.clone()
        } else {
            active
                .iter()
                .filter(|alert| !crate::alerts::wake_alert(alert.kind))
                .cloned()
                .collect()
        }
    }

    pub fn changed(
        self: &Arc<Self>,
        area: OpsArea,
        sink: Arc<dyn AppEventSink>,
        runtime: Arc<ProxyRuntimeState>,
    ) {
        let index = match area {
            OpsArea::Today => 0,
            OpsArea::Usage => 1,
            OpsArea::Diagnostics => 2,
        };
        if self.pending[index].swap(true, Ordering::AcqRel) {
            return;
        }
        let this = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut shutdown = runtime.subscribe_shutdown();
            let ready = if !*shutdown.borrow() {
                tokio::select! {
                    biased;
                    _=shutdown.changed()=>false,
                    _=tokio::time::sleep(std::time::Duration::from_secs(1))=>true,
                }
            } else {
                false
            };
            if let Some(this) = this.upgrade() {
                this.pending[index].store(false, Ordering::Release);
                if ready && !*shutdown.borrow() {
                    sink.emit_ops_changed(&OpsChanged { area });
                }
            }
        });
    }

    pub fn today<T: TimeZone>(
        &self,
        state: &StoredState,
        runtime: &ProxyRuntimeState,
        now: DateTime<Utc>,
        zone: &T,
    ) -> Result<TodayView, ErrorPayload> {
        let date = now.with_timezone(zone).date_naive();
        let from = first_valid_minute(date, NaiveTime::MIN, zone)?;
        let to = first_valid_minute(
            date.succ_opt().ok_or_else(storage_error)?,
            NaiveTime::MIN,
            zone,
        )?;
        let eligible: HashSet<_> = eligible_codex_accounts(state, runtime, &HashSet::new(), now)
            .into_iter()
            .map(|a| a.id)
            .collect();
        let serving = runtime.serving_id();
        let cooldowns = runtime
            .cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let errored_until = runtime
            .errored_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut slots = Vec::new();
        let mut accounts = state.codex_accounts.clone();
        accounts.sort_by_key(|a| a.order);
        for account in accounts {
            let quota = account.quota.as_ref();
            let reason = if account.state == AccountState::NeedsLogin {
                Some(RunReason::Login)
            } else if account
                .weekly_lock
                .as_ref()
                .is_some_and(|w| w.enabled && w.locked)
            {
                Some(RunReason::Locked)
            } else if !account.pool_enabled {
                Some(RunReason::Paused)
            } else if cooldowns
                .get(&account.id)
                .is_some_and(|until| *until > now)
            {
                Some(RunReason::Cooldown)
            } else if errored_until
                .get(&account.id)
                .is_some_and(|until| *until > now)
            {
                Some(RunReason::Unknown)
            } else if !eligible.contains(&account.id) {
                Some(RunReason::Exhausted)
            } else {
                None
            };
            slots.push(SlotHealth {
                account_id: account.id.clone(),
                serving: runtime.is_running() && serving.as_ref() == Some(&account.id),
                eligible: eligible.contains(&account.id),
                reason,
                observed_at: quota
                    .filter(|q| q.error.is_none())
                    .and_then(|q| q.updated_at.as_deref())
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|t| t.with_timezone(&Utc)),
                five_hour: quota.map(|q| q.five_hour.clone()).unwrap_or_default(),
                weekly: quota.map(|q| q.weekly.clone()).unwrap_or_default(),
            });
        }
        let mut result = TodayView {
            local_date: date.to_string(),
            zone: now.with_timezone(zone).offset().fix().to_string(),
            revision: Counter(0),
            rules: vec![],
            runs: vec![],
            upcoming: vec![],
            slots,
            recovery: *self.recovery.lock().unwrap_or_else(|e| e.into_inner()),
            last_success_at: None,
            recent: vec![],
            alerts: self.visible_alerts(date),
            storage: StorageState::Unavailable,
        };
        let data = self.db.as_ref().and_then(|db| {
            db.reconcile_accounts(&account_ids(state), now).ok()?;
            db.today_data(date, from, to, &account_ids(state), now).ok()
        });
        let Some(data) = data else {
            return Ok(result);
        };
        for slot in &mut result.slots {
            if slot.observed_at.is_none() {
                slot.observed_at = data.quota_observed.get(&slot.account_id).copied();
            }
        }
        for version in &data.schedule.rules {
            let rule = &version.rule;
            if !rule.enabled
                || !rule
                    .days
                    .contains(&(date.weekday().number_from_monday() as u8))
                || data
                    .occupied_minutes
                    .contains(&(rule.account_id.clone(), rule.time.clone()))
            {
                continue;
            }
            let time =
                NaiveTime::parse_from_str(&rule.time, "%H:%M").map_err(|_| storage_error())?;
            let due = first_valid_minute(date, time, zone)?;
            if due >= now && due >= version.effective_from && due < to {
                result.upcoming.push(Occurrence {
                    rule_id: rule.id.clone(),
                    account_id: rule.account_id.clone(),
                    due_at: due,
                });
            }
        }
        result.upcoming.sort_by(|a, b| {
            a.due_at
                .cmp(&b.due_at)
                .then(a.account_id.cmp(&b.account_id))
        });
        result.revision = data.schedule.revision;
        result.rules = data.schedule.rules.into_iter().map(|r| r.rule).collect();
        result.runs = data.runs;
        result.recent = data.recent;
        result.last_success_at = data.last_success_at;
        result.storage = data.storage;
        Ok(result)
    }
}

use chrono::Offset;

/// Resolve repeated minutes once, and advance missing local minutes without replaying them.
pub(crate) fn first_valid_minute<T: TimeZone>(
    date: NaiveDate,
    time: NaiveTime,
    zone: &T,
) -> Result<DateTime<Utc>, ErrorPayload> {
    let local = date.and_time(time);
    for minute in 0..=2880 {
        let candidate = local
            .checked_add_signed(Duration::minutes(minute))
            .ok_or_else(storage_error)?;
        if let Some(at) = zone.from_local_datetime(&candidate).earliest() {
            return Ok(at.with_timezone(&Utc));
        }
    }
    Err(storage_error())
}

impl AppController {
    pub async fn get_usage(&self, query: UsageQuery) -> Result<UsageView, ErrorPayload> {
        query.validate()?;
        let db = self.ops.db.as_ref().cloned().ok_or_else(storage_error)?;
        tokio::task::spawn_blocking(move || crate::usage::get_usage(&db, &query))
            .await
            .map_err(|_| storage_error())?
    }

    pub async fn get_switch_detail(
        &self,
        query: SwitchQuery,
    ) -> Result<SwitchDetail, ErrorPayload> {
        validate_ops_id(&query.switch_id)?;
        let db = self.ops.db.as_ref().cloned().ok_or_else(storage_error)?;
        tokio::task::spawn_blocking(move || crate::usage::get_switch_detail(&db, &query))
            .await
            .map_err(|_| storage_error())?
    }

    pub async fn export_usage(&self, query: ExportQuery) -> Result<ExportView, ErrorPayload> {
        let db = self.ops.db.as_ref().cloned().ok_or_else(storage_error)?;
        tokio::task::spawn_blocking(move || crate::usage::export_usage(&db, query))
            .await
            .map_err(|_| storage_error())?
    }

    pub async fn clear_telemetry(&self, query: ClearQuery) -> Result<ClearResult, ErrorPayload> {
        query.validate()?;
        let db = self.ops.db.as_ref().cloned().ok_or_else(storage_error)?;
        let result = tokio::task::spawn_blocking(move || db.clear_telemetry(Utc::now()))
            .await
            .map_err(|_| storage_error())??;
        if let Some(telemetry) = self.runtime.telemetry.get() {
            telemetry.on_clear(u64::try_from(result.epoch.0).map_err(|_| storage_error())?);
        }
        for area in [OpsArea::Usage, OpsArea::Today] {
            self.ops
                .changed(area, Arc::clone(&self.sink), Arc::clone(&self.runtime));
        }
        Ok(result)
    }

    pub async fn retry_wakeup(&self, query: RetryQuery) -> Result<Run, ErrorPayload> {
        validate_ops_id(&query.run_id)?;
        if !self.ops.wakeup_ready.load(Ordering::Acquire) {
            return Err(storage_error());
        }
        let guard = self.ops_account_lock.lock().await;
        let db = self.ops.db.as_ref().cloned().ok_or_else(storage_error)?;
        let store = self.store.clone();
        let run = tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|_| storage_error())?
                .state;
            db.retry_wakeup(&query.run_id, &account_ids(&state), Utc::now())
        })
        .await
        .map_err(|_| storage_error())??;
        drop(guard);
        crate::alerts::refresh(self).await;
        self.ops.changed(
            OpsArea::Today,
            Arc::clone(&self.sink),
            Arc::clone(&self.runtime),
        );
        self.ops.wakeup.notify_one();
        Ok(run)
    }

    pub async fn get_today(&self) -> Result<TodayView, ErrorPayload> {
        let _guard = self.ops_account_lock.lock().await;
        let (store, ops, runtime) = (
            self.store.clone(),
            Arc::clone(&self.ops),
            Arc::clone(&self.runtime),
        );
        tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|_| storage_error())?
                .state;
            ops.today(&state, &runtime, Utc::now(), &Local)
        })
        .await
        .map_err(|_| storage_error())?
    }

    pub async fn save_schedule(&self, write: ScheduleWrite) -> Result<TodayView, ErrorPayload> {
        write.validate()?;
        let guard = self.ops_account_lock.lock().await;
        let (store, ops) = (self.store.clone(), Arc::clone(&self.ops));
        let state = tokio::task::spawn_blocking(move || {
            let state = store
                .load_state_resilient()
                .map_err(|_| storage_error())?
                .state;
            let db = ops.db.as_ref().ok_or_else(storage_error)?;
            let now = Utc::now();
            db.save_schedule(&write, &account_ids(&state), now)?;
            Ok::<_, ErrorPayload>(state)
        })
        .await
        .map_err(|_| storage_error())??;
        crate::alerts::refresh(self).await;
        let (ops, runtime) = (Arc::clone(&self.ops), Arc::clone(&self.runtime));
        let view = tokio::task::spawn_blocking(move || {
            ops.today(&state, &runtime, Utc::now(), &Local)
        })
        .await
        .map_err(|_| storage_error())??;
        drop(guard);
        self.ops.changed(
            OpsArea::Today,
            Arc::clone(&self.sink),
            Arc::clone(&self.runtime),
        );
        Ok(view)
    }

    pub(crate) async fn reconcile_ops_accounts(&self, state: StoredState) {
        if let Some(db) = &self.ops.db {
            let db = Arc::clone(db);
            let _ = tokio::task::spawn_blocking(move || {
                db.reconcile_accounts(&account_ids(&state), Utc::now())
            })
            .await;
        }
        crate::alerts::refresh(self).await;
        self.ops.changed(
            OpsArea::Today,
            Arc::clone(&self.sink),
            Arc::clone(&self.runtime),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ErrorCode;
    use crate::models::{NoopEventSink, StoredCodexAccount};
    use chrono::{FixedOffset, TimeZone};

    #[derive(Default)]
    struct EventCounts(
        std::sync::atomic::AtomicUsize,
        Mutex<Option<Box<dyn Fn() + Send>>>,
    );
    impl AppEventSink for EventCounts {
        fn emit_ops_changed(&self, _: &OpsChanged) {
            self.0.fetch_add(1, Ordering::AcqRel);
            let after = self.1.lock().unwrap().take();
            if let Some(after) = after {
                after();
            }
        }
        fn emit_snapshot_changed(&self, _: &crate::models::AppSnapshot) {}
        fn emit_auto_switched(&self, _: &crate::models::FailoverEvent) {}
        fn emit_prime_now_done(&self, _: &crate::models::PrimeNowDoneEvent) {}
        fn emit_codex_login_done(&self, _: &crate::models::LoginDoneEvent) {}
        fn emit_agy_login_done(&self, _: &crate::models::LoginDoneEvent) {}
        fn emit_navigate_tab(&self, _: &crate::models::NavigateTabEvent) {}
        fn rebuild_tray(&self) {}
    }

    #[tokio::test]
    async fn ops_usage_commands_validate_and_use_isolated_storage() {
        let root = std::env::temp_dir().join(format!("aisw-ops-usage-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(root.clone()).unwrap();
        let ctrl = AppController::new(store, Arc::new(NoopEventSink));
        let from = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap();
        let to = from + Duration::hours(1);
        let query = UsageQuery {
            from,
            to,
            account_id: None,
            model: None,
            offset: None,
        };
        assert_eq!(
            ctrl.get_usage(query.clone())
                .await
                .unwrap()
                .summary
                .requests,
            Counter(0)
        );
        assert_eq!(
            ctrl.export_usage(ExportQuery {
                from,
                to,
                account_id: None,
                model: None
            })
            .await
            .unwrap()
            .version,
            1
        );
        let mut invalid = query;
        invalid.to = from;
        assert_eq!(
            ctrl.get_usage(invalid).await.unwrap_err().code,
            ErrorCode::ErrValidation
        );
        assert_eq!(
            ctrl.clear_telemetry(ClearQuery { confirm: false })
                .await
                .unwrap_err()
                .code,
            ErrorCode::ErrValidation
        );
        assert_eq!(ctrl.ops.db.as_ref().unwrap().epoch(), 0);
        assert_eq!(
            ctrl.clear_telemetry(ClearQuery { confirm: true })
                .await
                .unwrap()
                .epoch,
            Counter(1)
        );
        assert_eq!(
            ctrl.get_switch_detail(SwitchQuery {
                switch_id: "invalid".into()
            })
            .await
            .unwrap_err()
            .code,
            ErrorCode::ErrValidation
        );
        assert_eq!(
            ctrl.get_switch_detail(SwitchQuery {
                switch_id: uuid::Uuid::new_v4().to_string()
            })
            .await
            .unwrap_err()
            .code,
            ErrorCode::ErrNotFound
        );
        assert_eq!(
            ctrl.retry_wakeup(RetryQuery {
                run_id: uuid::Uuid::new_v4().to_string()
            })
            .await
            .unwrap_err()
            .code,
            ErrorCode::ErrNotFound
        );
        drop(ctrl);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ops_changed_coalesces_per_area_and_respects_shutdown() {
        let root = std::env::temp_dir().join(format!("aisw-ops-events-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(root.clone()).unwrap();
        let state = StoredState::default();
        let ops = Arc::new(OpsRuntime::new(&store, Some(&state)));
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, String::new()));
        let counts = Arc::new(EventCounts::default());
        for _ in 0..10 {
            ops.changed(OpsArea::Today, counts.clone(), runtime.clone());
        }
        ops.changed(OpsArea::Usage, counts.clone(), runtime.clone());
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 0);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 2);
        ops.changed(OpsArea::Today, counts.clone(), runtime.clone());
        tokio::task::yield_now().await;
        runtime.signal_shutdown();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 2);
        let pre_signaled = Arc::new(ProxyRuntimeState::from_stored(&state, String::new()));
        pre_signaled.signal_shutdown();
        ops.changed(OpsArea::Diagnostics, counts.clone(), pre_signaled);
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 2);
        drop(ops);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ops_changed_preserves_changes_during_publication() {
        let root = std::env::temp_dir().join(format!("aisw-ops-publish-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(root.clone()).unwrap();
        let state = StoredState::default();
        let ops = Arc::new(OpsRuntime::new(&store, Some(&state)));
        let runtime = Arc::new(ProxyRuntimeState::from_stored(&state, String::new()));
        let counts = Arc::new(EventCounts::default());
        let (next_ops, next_runtime, next_sink) = (
            Arc::downgrade(&ops),
            Arc::downgrade(&runtime),
            Arc::downgrade(&counts),
        );
        *counts.1.lock().unwrap() = Some(Box::new(move || {
            if let (Some(ops), Some(runtime), Some(sink)) = (
                next_ops.upgrade(),
                next_runtime.upgrade(),
                next_sink.upgrade(),
            ) {
                ops.changed(OpsArea::Today, sink, runtime);
            }
        }));
        ops.changed(OpsArea::Today, counts.clone(), runtime.clone());
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 1);
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.0.load(Ordering::Acquire), 2);
        drop(ops);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ops_today_schedule_and_removed_slot_reconcile() {
        let root = std::env::temp_dir().join(format!("aisw-ops-today-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(root.clone()).unwrap();
        let mut state = StoredState::default();
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_test".into(),
            name: "Never exported".into(),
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
        let ctrl = AppController::new(store.clone(), Arc::new(NoopEventSink));
        let now = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 32).unwrap();
        let zone = FixedOffset::east_opt(7 * 3600).unwrap();
        let write = ScheduleWrite {
            expected_revision: Counter(0),
            rules: vec![Rule {
                id: uuid::Uuid::new_v4().to_string(),
                account_id: "cdx_test".into(),
                enabled: true,
                days: vec![4],
                time: "18:00".into(),
            }],
        };
        ctrl.ops
            .db
            .as_ref()
            .unwrap()
            .save_schedule(&write, &account_ids(&state), now)
            .unwrap();
        let today = ctrl.ops.today(&state, &ctrl.runtime, now, &zone).unwrap();
        assert_eq!(today.revision, Counter(1));
        assert_eq!(today.local_date, "2026-12-17");
        assert_eq!(today.upcoming.len(), 1);
        assert_eq!(
            today.upcoming[0].due_at,
            Utc.with_ymd_and_hms(2026, 12, 17, 11, 0, 0).unwrap()
        );
        let db = ctrl.ops.db.as_ref().unwrap();
        let mut malformed = write.rules[0].clone();
        malformed.time = "99:99".into();
        db.connection()
            .unwrap()
            .execute(
                "UPDATE rules SET rule_json=?1",
                [serde_json::to_string(&malformed).unwrap()],
            )
            .unwrap();
        assert_eq!(
            ctrl.ops
                .today(&state, &ctrl.runtime, now, &zone)
                .unwrap()
                .storage,
            StorageState::Unavailable
        );
        db.connection()
            .unwrap()
            .execute(
                "UPDATE rules SET rule_json=?1",
                [serde_json::to_string(&write.rules[0]).unwrap()],
            )
            .unwrap();
        ctrl.delete_account(crate::models::DeleteAccountRequest {
            tool_id: crate::models::ToolId::Codex,
            account_id: "cdx_test".into(),
            delete_profile_data: false,
        })
        .await
        .unwrap();
        let today = ctrl.get_today().await.unwrap();
        assert!(today.rules.is_empty());
        assert_eq!(today.revision, Counter(2));
        drop(ctrl);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ops_today_unavailable_storage_does_not_block_legacy_snapshot() {
        let root =
            std::env::temp_dir().join(format!("aisw-ops-unavailable-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(root.clone()).unwrap();
        std::fs::write(store.ops_db_path(), b"broken sqlite").unwrap();
        let ctrl = AppController::new(store, Arc::new(NoopEventSink));
        assert!(ctrl.get_snapshot().await.is_ok());
        let view = ctrl.get_today().await.unwrap();
        assert_eq!(view.storage, StorageState::Unavailable);
        assert_eq!(view.revision, Counter(0));
        assert_eq!(
            ctrl.save_schedule(ScheduleWrite {
                expected_revision: Counter(0),
                rules: vec![]
            })
            .await
            .unwrap_err()
            .code,
            ErrorCode::ErrInvalidState
        );
        drop(ctrl);
        std::fs::remove_dir_all(root).unwrap();
    }
}
