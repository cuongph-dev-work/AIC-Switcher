use crate::app_state::AppController;
use crate::models::ops::{Alert, AlertAction, AlertKind, OpsArea, RecoveryState, Run, RunStatus};
use crate::models::AccountState;
use crate::store::StoredState;
use chrono::{Local, NaiveDate, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOTIFICATION_INTERVAL: Duration = Duration::from_secs(15 * 60);
const MAX_NOTIFICATION_GROUPS: usize = 4096;

#[derive(Clone)]
pub(crate) struct AlertSpec {
    pub kind: AlertKind,
    pub account_id: Option<String>,
    pub run_id: Option<String>,
    pub action: AlertAction,
}

#[derive(Clone)]
pub(crate) struct AlertNotice {
    pub id: String,
    pub kind: AlertKind,
}

pub(crate) struct AlertUpdate {
    pub changed: bool,
    pub notices: Vec<AlertNotice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Group(u8, Option<String>);

fn group(kind: AlertKind, account: &Option<String>, run: &Option<String>) -> Group {
    match kind {
        AlertKind::Login => Group(0, account.clone()),
        AlertKind::Recovery => Group(1, None),
        AlertKind::WakeFailed => Group(2, run.clone()),
        AlertKind::WakeUnknown => Group(3, run.clone()),
        AlertKind::PoolEmpty => Group(4, None),
    }
}

#[derive(Default)]
pub(crate) struct AlertLedger {
    pub day: Option<NaiveDate>,
    notifications: HashMap<Group, Instant>,
}

impl AlertLedger {
    pub fn reconcile(
        &mut self,
        active: &mut Vec<Alert>,
        mut desired: Vec<AlertSpec>,
        day: NaiveDate,
        now: Instant,
    ) -> AlertUpdate {
        self.notifications
            .retain(|_, last| now.saturating_duration_since(*last) < NOTIFICATION_INTERVAL);
        let mut previous: HashMap<_, _> = active
            .iter()
            .map(|alert| {
                (
                    group(alert.kind, &alert.account_id, &alert.run_id),
                    alert.clone(),
                )
            })
            .collect();
        desired.sort_by_key(|spec| group(spec.kind, &spec.account_id, &spec.run_id));
        desired.dedup_by(|a, b| {
            group(a.kind, &a.account_id, &a.run_id) == group(b.kind, &b.account_id, &b.run_id)
        });
        let mut next = Vec::with_capacity(desired.len());
        let mut notices = Vec::new();
        for spec in desired {
            let key = group(spec.kind, &spec.account_id, &spec.run_id);
            let existing = previous.remove(&key);
            let new_incident = existing.is_none();
            let id = existing
                .map(|alert| alert.id)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            if new_incident
                && !self.notifications.contains_key(&key)
                && self.notifications.len() < MAX_NOTIFICATION_GROUPS
            {
                self.notifications.insert(key, now);
                notices.push(AlertNotice {
                    id: id.clone(),
                    kind: spec.kind,
                });
            }
            next.push(Alert {
                id,
                kind: spec.kind,
                account_id: spec.account_id,
                run_id: spec.run_id,
                action: spec.action,
            });
        }
        let changed = *active != next;
        *active = next;
        self.day = Some(day);
        AlertUpdate { changed, notices }
    }
}

fn existing_spec(alert: &Alert) -> AlertSpec {
    AlertSpec {
        kind: alert.kind,
        account_id: alert.account_id.clone(),
        run_id: alert.run_id.clone(),
        action: alert.action,
    }
}

fn recovery_spec() -> AlertSpec {
    AlertSpec {
        kind: AlertKind::Recovery,
        account_id: None,
        run_id: None,
        action: AlertAction::Diagnose,
    }
}

fn wake_alert(kind: AlertKind) -> bool {
    matches!(kind, AlertKind::WakeFailed | AlertKind::WakeUnknown)
}

fn emit(controller: &AppController, notices: Vec<AlertNotice>) {
    if *controller.runtime.subscribe_shutdown().borrow() {
        return;
    }
    for notice in notices {
        controller.sink.notify_ops_alert(&notice.id, notice.kind);
    }
}

pub(crate) fn set_recovery(controller: &AppController, state: RecoveryState) {
    let update = {
        let mut recovery = controller
            .ops
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *recovery == state {
            return;
        }
        *recovery = state;
        let mut active = controller
            .ops
            .alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut ledger = controller
            .ops
            .alert_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let day = Local::now().date_naive();
        let mut desired: Vec<_> = active
            .iter()
            .filter(|alert| {
                alert.kind != AlertKind::Recovery
                    && (!wake_alert(alert.kind) || ledger.day == Some(day))
                    && (state != RecoveryState::Degraded || alert.kind != AlertKind::PoolEmpty)
            })
            .map(existing_spec)
            .collect();
        if state == RecoveryState::Degraded {
            desired.push(recovery_spec());
        }
        ledger.reconcile(&mut active, desired, day, Instant::now())
    };
    emit(controller, update.notices);
    controller.ops.changed(
        OpsArea::Today,
        controller.sink.clone(),
        controller.runtime.clone(),
    );
}

fn account_specs(controller: &AppController, state: &StoredState) -> Vec<AlertSpec> {
    let mut desired = Vec::new();
    for account in &state.codex_accounts {
        if account.state == AccountState::NeedsLogin {
            desired.push(AlertSpec {
                kind: AlertKind::Login,
                account_id: Some(account.id.clone()),
                run_id: None,
                action: AlertAction::Relogin,
            });
        }
    }
    let enabled: Vec<_> = state
        .codex_accounts
        .iter()
        .filter(|account| account.pool_enabled)
        .collect();
    let empty = crate::runtime::eligible_codex_accounts(
        state,
        &controller.runtime,
        &std::collections::HashSet::new(),
        Utc::now(),
    )
    .is_empty();
    if !enabled.is_empty()
        && empty
        && !enabled
            .iter()
            .all(|account| account.state == AccountState::NeedsLogin)
    {
        desired.push(AlertSpec {
            kind: AlertKind::PoolEmpty,
            account_id: None,
            run_id: None,
            action: AlertAction::Pool,
        });
    }
    desired
}

fn run_specs(runs: Vec<Run>) -> Vec<AlertSpec> {
    runs.into_iter()
        .filter_map(|run| {
            let (kind, action) = match run.status {
                RunStatus::Failed => (
                    AlertKind::WakeFailed,
                    if run.retryable {
                        AlertAction::Retry
                    } else {
                        AlertAction::Detail
                    },
                ),
                RunStatus::Unconfirmed => (AlertKind::WakeUnknown, AlertAction::Detail),
                _ => return None,
            };
            Some(AlertSpec {
                kind,
                account_id: Some(run.account_id),
                run_id: Some(run.id),
                action,
            })
        })
        .collect()
}

pub(crate) fn publish(
    controller: &AppController,
    state: &StoredState,
    runs: Option<Vec<Run>>,
    day: NaiveDate,
) {
    let mut desired = account_specs(controller, state);
    let unknown_runs = runs.is_none();
    if let Some(runs) = runs {
        desired.extend(run_specs(runs));
    }
    let update = {
        let recovery = controller
            .ops
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut active = controller
            .ops
            .alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut ledger = controller
            .ops
            .alert_ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if unknown_runs && ledger.day == Some(day) {
            desired.extend(
                active
                    .iter()
                    .filter(|alert| wake_alert(alert.kind))
                    .map(existing_spec),
            );
        }
        if *recovery == RecoveryState::Degraded {
            desired.retain(|spec| spec.kind != AlertKind::PoolEmpty);
            desired.push(recovery_spec());
        }
        ledger.reconcile(&mut active, desired, day, Instant::now())
    };
    emit(controller, update.notices);
    if update.changed {
        controller.ops.changed(
            OpsArea::Today,
            controller.sink.clone(),
            controller.runtime.clone(),
        );
    }
}

pub(crate) async fn refresh(controller: &AppController) {
    if *controller.runtime.subscribe_shutdown().borrow() {
        return;
    }
    let (store, db) = (controller.store.clone(), controller.ops.db.clone());
    let snapshot = tokio::task::spawn_blocking(move || {
        let state = store.load_state_resilient()?.state;
        let day = Local::now().date_naive();
        let runs = db.and_then(|db| {
            db.alert_runs(day, &crate::ops::account_ids(&state), Utc::now())
                .ok()
        });
        Ok::<_, anyhow::Error>((state, runs, day))
    })
    .await;
    if *controller.runtime.subscribe_shutdown().borrow() {
        return;
    }
    if let Ok(Ok((state, runs, day))) = snapshot {
        publish(controller, &state, runs, day);
    }
}

pub(crate) async fn run(controller: Arc<AppController>) {
    let mut shutdown = controller.runtime.subscribe_shutdown();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {biased; _=shutdown.changed()=>break,_=timer.tick()=>{}}
        refresh(&controller).await;
    }
}

pub(crate) fn native_toast_copy(kind: AlertKind) -> (&'static str, &'static str, &'static str) {
    let message = match kind {
        AlertKind::Login => "Cần đăng nhập lại",
        AlertKind::Recovery => "Cần kiểm tra kết nối",
        AlertKind::WakeFailed => "Lượt đánh thức chưa chạy",
        AlertKind::WakeUnknown => "Chưa xác nhận lượt đánh thức",
        AlertKind::PoolEmpty => "Chưa có tài khoản sẵn sàng",
    };
    ("AI Switcher", message, "Mở Today để kiểm tra.")
}

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertActivation {
    alert_id: String,
}

#[cfg(windows)]
pub(crate) fn show_native(app: &tauri::AppHandle, id: &str, kind: AlertKind) {
    use tauri::{Emitter, Manager};
    if crate::models::ops::validate_ops_id(id).is_err() {
        return;
    }
    let Some(controller) = app.try_state::<Arc<AppController>>() else {
        return;
    };
    let runtime = Arc::downgrade(&controller.runtime);
    let (app, id) = (app.clone(), id.to_string());
    tauri::async_runtime::spawn_blocking(move || {
        let Some(current) = runtime.upgrade() else {
            return;
        };
        if *current.subscribe_shutdown().borrow() {
            return;
        }
        let (title, message, hint) = native_toast_copy(kind);
        let activated_app = app.clone();
        let toast = tauri_winrt_notification::Toast::new(&app.config().identifier)
            .title(title)
            .text1(message)
            .text2(hint)
            .on_activated(move |_| {
                let Some(current) = runtime.upgrade() else {
                    return Ok(());
                };
                if *current.subscribe_shutdown().borrow() {
                    return Ok(());
                }
                let win_app = activated_app.clone();
                let _ = activated_app.run_on_main_thread(move || {
                    crate::tray::show_main_window(&win_app);
                });
                let _ = activated_app.emit_to(
                    "main",
                    "ops-toast-activated",
                    &AlertActivation {
                        alert_id: id.clone(),
                    },
                );
                Ok(())
            });
        let _ = toast.show();
    });
}

#[cfg(not(windows))]
pub(crate) fn show_native(_app: &tauri::AppHandle, _id: &str, _kind: AlertKind) {}

#[cfg(test)]
mod tests;
