use super::*;
use crate::models::ops::{Counter, Rule, RunStatus, ScheduleWrite};
use crate::models::*;
use crate::ops_store::{OpsStore, RunCandidate};
use crate::store::Store;
use axum::{
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{Datelike, Duration as ChronoDuration, Timelike};
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    OnceLock,
};

struct Sink;
fn sample() -> (u64, Option<bool>) {
    static START: OnceLock<Instant> = OnceLock::new();
    (
        START.get_or_init(Instant::now).elapsed().as_millis() as u64,
        Some(true),
    )
}

fn interrupt(target: &OnceLock<std::sync::Weak<AppController>>, resume: bool) {
    let controller = target.get().unwrap().upgrade().unwrap();
    let observed = |uptime_ms, active_ms, online| crate::recovery::PlatformSample {
        uptime_ms,
        active_ms,
        online: Some(online),
    };
    controller
        .recovery
        .observe(observed(0, 0, true), Instant::now());
    if resume {
        controller
            .recovery
            .observe(observed(120_000, 1000, true), Instant::now());
    } else {
        controller
            .recovery
            .observe(observed(1000, 1000, false), Instant::now());
        controller
            .recovery
            .observe(observed(2000, 2000, true), Instant::now());
    }
}
impl AppEventSink for Sink {
    fn emit_snapshot_changed(&self, _: &AppSnapshot) {}
    fn emit_auto_switched(&self, _: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_navigate_tab(&self, _: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

struct Fixture {
    controller: Arc<AppController>,
    job: WakeupJob,
    server: tokio::task::JoinHandle<()>,
    sends: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
    oauth: Arc<AtomicUsize>,
    release: Arc<tokio::sync::Notify>,
    observed: Arc<OnceLock<Arc<OpsStore>>>,
    dir: std::path::PathBuf,
}

impl Fixture {
    async fn new(case: &'static str) -> Self {
        let sends = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let oauth = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let observed = Arc::new(OnceLock::<Arc<OpsStore>>::new());
        let interruption = Arc::new(OnceLock::<std::sync::Weak<AppController>>::new());
        let (count, gate, primed, signal) = (
            reads.clone(),
            release.clone(),
            sends.clone(),
            interruption.clone(),
        );
        let usage = get(move || {
            let (count, gate, primed, signal) =
                (count.clone(), gate.clone(), primed.clone(), signal.clone());
            async move {
                let attempt = count.fetch_add(1, Ordering::AcqRel);
                if case == "retry" && attempt == 0 {
                    return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "synthetic")
                        .into_response();
                }
                let first = primed.load(Ordering::Acquire) == 0;
                if !first && case.starts_with("interrupt_verify") {
                    interrupt(&signal, case.ends_with("resume"));
                }
                if case == "preflight_timeout" {
                    gate.notified().await;
                }
                let now = Utc::now().timestamp();
                let mut value = json!({"rate_limit":{
                    "primary_window":{"used_percent":if first {0} else {1},"limit_window_seconds":18000,"reset_at":if first {now-100} else {now+10000}},
                    "secondary_window":{"used_percent":10,"limit_window_seconds":604800}
                }});
                if case == "unknown" {
                    value["rate_limit"]
                        .as_object_mut()
                        .unwrap()
                        .remove("secondary_window");
                }
                Json(value).into_response()
            }
        });
        let (count, gate, checking, signal) = (
            sends.clone(),
            release.clone(),
            observed.clone(),
            interruption.clone(),
        );
        let send = post(move || {
            let (count, gate, checking, signal) = (
                count.clone(),
                gate.clone(),
                checking.clone(),
                signal.clone(),
            );
            async move {
                count.fetch_add(1, Ordering::AcqRel);
                let db = checking.get().unwrap();
                let durable: bool = db.connection().unwrap().query_row("SELECT count(*)=1 FROM runs WHERE claim_at IS NOT NULL AND sent_at IS NOT NULL AND status='sending'", [], |r| r.get(0)).unwrap();
                assert!(
                    durable,
                    "provider must only receive after the durable send boundary"
                );
                if case.starts_with("interrupt_send") {
                    interrupt(&signal, case.ends_with("resume"));
                }
                if case == "send_timeout" {
                    gate.notified().await;
                }
                let status = if case == "http401" {
                    axum::http::StatusCode::UNAUTHORIZED
                } else {
                    axum::http::StatusCode::OK
                };
                (status, "data: [DONE]\n\n")
            }
        });
        let oauth_calls = oauth.clone();
        let app = Router::new().route("/usage", usage).route("/send", send).route("/oauth", post(move || {
            let calls = oauth_calls.clone(); async move {
                calls.fetch_add(1, Ordering::AcqRel);
                let jwt = format!("e30.{}.synthetic", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"exp":Utc::now().timestamp()+3600})).unwrap()));
                Json(json!({"access_token":jwt,"refresh_token":"synthetic-next","expires_in":3600}))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let dir = std::env::temp_dir().join(format!("aisw-scheduled-{}", uuid::Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let mut state = StoredState::default();
        state.settings.auto_refresh_codex_oauth = case == "http401";
        state.settings.auto_start_proxy = false;
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_fake".into(),
            name: "Synthetic".into(),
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
        let profile = store.account_dir(&ToolId::Codex, "cdx_fake").unwrap();
        std::fs::create_dir_all(&profile).unwrap();
        let jwt = format!(
            "e30.{}.synthetic",
            URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({"exp":Utc::now().timestamp()+3600})).unwrap())
        );
        std::fs::write(
            profile.join("auth.json"),
            serde_json::to_vec(&json!({"tokens":{"access_token":jwt,"refresh_token":"synthetic"}}))
                .unwrap(),
        )
        .unwrap();
        let mut controller = AppController::new(store, Arc::new(Sink));
        let runtime = Arc::get_mut(&mut controller.runtime).unwrap();
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        runtime.endpoints.codex_npm_latest_url = format!("http://127.0.0.1:{port}/missing");
        runtime.endpoints.codex_responses_url = format!("http://127.0.0.1:{port}/send");
        runtime.endpoints.oauth_token_url = format!("http://127.0.0.1:{port}/oauth");
        runtime.endpoints.allow_test_oauth_origin = true;
        let controller = Arc::new(controller);
        assert!(interruption.set(Arc::downgrade(&controller)).is_ok());
        let db = controller.ops.db.as_ref().unwrap();
        let due = Utc::now()
            .with_second(0)
            .unwrap()
            .with_nanosecond(0)
            .unwrap();
        let accounts = std::collections::HashSet::from(["cdx_fake".to_string()]);
        let rule_id = uuid::Uuid::new_v4().to_string();
        let schedule = ScheduleWrite {
            expected_revision: Counter(0),
            rules: vec![Rule {
                id: rule_id.clone(),
                account_id: "cdx_fake".into(),
                enabled: true,
                days: vec![due.weekday().number_from_monday() as u8],
                time: due.format("%H:%M").to_string(),
            }],
        };
        db.save_schedule(&schedule, &accounts, due - ChronoDuration::hours(1))
            .unwrap();
        db.insert_occurrence(
            &RunCandidate {
                revision: Counter(1),
                rule_id,
                due_at: due,
                local_date: due.date_naive(),
                missed: false,
            },
            &accounts,
            Utc::now(),
        )
        .unwrap();
        let job = db.queued_wakeups().unwrap().remove(0);
        assert!(observed.set(db.clone()).is_ok());
        Self {
            controller,
            job,
            server,
            sends,
            reads,
            oauth,
            release,
            observed,
            dir,
        }
    }
    async fn close(self) {
        self.release.notify_waiters();
        tokio::task::yield_now().await;
        self.server.abort();
        let _ = self.server.await;
        drop(self.controller);
        drop(self.observed);
        assert!(self.dir.starts_with(std::env::temp_dir()));
        let _ = std::fs::remove_dir_all(self.dir);
    }
}

#[tokio::test]
async fn scheduled_prime_sends_once_and_uses_persisted_status_for_timeout_and_http401() {
    for case in [
        "confirmed",
        "http401",
        "unknown",
        "send_timeout",
        "preflight_timeout",
        "busy",
    ] {
        let f = Fixture::new(case).await;
        let hold = (case == "busy").then(|| {
            PrimeLockGuard::try_acquire(f.controller.locks.clone(), "cdx_manual").unwrap()
        });
        let timing = ScheduledTiming {
            sample,
            total: if case == "preflight_timeout" {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(3)
            },
            send: Duration::from_millis(100),
            verify: PrimeTimingConfig {
                poll_delay: Duration::from_millis(10),
                max_polls: 3,
                wall_budget: Duration::from_millis(300),
            },
        };
        execute(f.controller.clone(), f.job.clone(), timing).await;
        let db = f.controller.ops.db.as_ref().unwrap();
        let accounts = std::collections::HashSet::from(["cdx_fake".to_string()]);
        let run = db
            .runs_for_day(f.job.run.due_at.date_naive(), &accounts, Utc::now())
            .unwrap()
            .remove(0);
        let expected = match case {
            "confirmed" => RunStatus::Confirmed,
            "http401" | "preflight_timeout" => RunStatus::Failed,
            "send_timeout" => RunStatus::Unconfirmed,
            _ => RunStatus::Skipped,
        };
        assert_eq!(run.status, expected, "{case}");
        assert_eq!(
            f.sends.load(Ordering::Acquire),
            usize::from(matches!(case, "confirmed" | "http401" | "send_timeout")),
            "{case}"
        );
        assert_eq!(run.retryable, case == "preflight_timeout", "{case}");
        if case == "http401" {
            assert_eq!(f.oauth.load(Ordering::Acquire), 0);
            assert_eq!(f.reads.load(Ordering::Acquire), 1);
            assert_eq!(run.reason, Some(RunReason::Http));
        }
        if case == "busy" {
            assert_eq!(f.reads.load(Ordering::Acquire), 0);
            assert_eq!(run.reason, Some(RunReason::Busy));
        }
        assert!(run.finished_at.is_some());
        drop(hold);
        f.close().await;
    }
}

#[tokio::test]
async fn scheduled_prime_rechecks_changes_while_waiting_to_claim() {
    for case in ["paused", "changed", "removed", "shutdown"] {
        let f = Fixture::new("confirmed").await;
        let gate = f.controller.ops_account_lock.lock().await;
        let mut changes = f.controller.runtime.quota_reads.subscribe();
        let controller = f.controller.clone();
        let job = f.job.clone();
        let task = tokio::spawn(async move {
            execute(
                controller,
                job,
                ScheduledTiming {
                    total: Duration::from_secs(10),
                    send: Duration::from_secs(2),
                    sample,
                    verify: PrimeTimingConfig {
                        poll_delay: Duration::from_millis(10),
                        max_polls: 3,
                        wall_budget: Duration::from_secs(2),
                    },
                },
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (active, report) = f.controller.runtime.quota_reads.snapshot();
                if !active && report.is_some_and(|report| report.successful.contains("cdx_fake")) {
                    break;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let reason = match case {
            "paused" => {
                f.controller
                    .store
                    .update_state(|state| {
                        state.codex_accounts[0].pool_enabled = false;
                        Ok(())
                    })
                    .unwrap();
                RunReason::Paused
            }
            "removed" => {
                f.controller
                    .store
                    .update_state(|state| {
                        state.codex_accounts.clear();
                        Ok(())
                    })
                    .unwrap();
                RunReason::Removed
            }
            "changed" => {
                let db = f.controller.ops.db.as_ref().unwrap();
                let schedule = db.schedule_snapshot().unwrap();
                let mut rules: Vec<_> = schedule.rules.into_iter().map(|r| r.rule).collect();
                rules[0].enabled = false;
                db.save_schedule(
                    &ScheduleWrite {
                        expected_revision: schedule.revision,
                        rules,
                    },
                    &std::collections::HashSet::from(["cdx_fake".into()]),
                    Utc::now(),
                )
                .unwrap();
                RunReason::Changed
            }
            _ => {
                f.controller.runtime.signal_shutdown();
                RunReason::Interrupted
            }
        };
        drop(gate);
        task.await.unwrap();
        let run = f
            .controller
            .ops
            .db
            .as_ref()
            .unwrap()
            .runs_for_day(
                f.job.run.due_at.date_naive(),
                &std::collections::HashSet::from(["cdx_fake".into()]),
                Utc::now(),
            )
            .unwrap()
            .remove(0);
        assert_eq!(run.status, RunStatus::Skipped, "{case}");
        assert_eq!(run.reason, Some(reason), "{case}");
        assert_eq!(f.sends.load(Ordering::Acquire), 0, "{case}");
        assert!(run.sent_at.is_none());
        f.close().await;
    }
}

#[tokio::test]
async fn scheduled_prime_manual_retry_notifies_the_worker_and_can_only_retry_once() {
    let f = Fixture::new("retry").await;
    let timing = ScheduledTiming {
        sample,
        total: Duration::from_secs(10),
        send: Duration::from_secs(2),
        verify: PrimeTimingConfig {
            poll_delay: Duration::from_millis(10),
            max_polls: 3,
            wall_budget: Duration::from_secs(2),
        },
    };
    execute(f.controller.clone(), f.job.clone(), timing).await;
    let notified = f.controller.ops.wakeup.notified();
    let queued = f
        .controller
        .retry_wakeup(crate::models::ops::RetryQuery {
            run_id: f.job.run.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(queued.status, RunStatus::Queued);
    tokio::time::timeout(Duration::from_secs(1), notified)
        .await
        .unwrap();
    let job = f
        .controller
        .ops
        .db
        .as_ref()
        .unwrap()
        .queued_wakeups()
        .unwrap()
        .remove(0);
    execute(f.controller.clone(), job, timing).await;
    let run = f
        .controller
        .ops
        .db
        .as_ref()
        .unwrap()
        .runs_for_day(
            f.job.run.due_at.date_naive(),
            &std::collections::HashSet::from(["cdx_fake".into()]),
            Utc::now(),
        )
        .unwrap()
        .remove(0);
    assert_eq!(run.status, RunStatus::Confirmed);
    assert_eq!(f.sends.load(Ordering::Acquire), 1);
    assert!(f
        .controller
        .retry_wakeup(crate::models::ops::RetryQuery {
            run_id: f.job.run.id.clone()
        })
        .await
        .is_err());
    f.close().await;
}

#[tokio::test]
async fn scheduler_loop_admits_once_dispatches_and_stops_on_shutdown() {
    let f = Fixture::new("confirmed").await;
    f.controller
        .ops
        .db
        .as_ref()
        .unwrap()
        .connection()
        .unwrap()
        .execute("DELETE FROM runs", [])
        .unwrap();
    let ticked = Arc::new(tokio::sync::Notify::new());
    let entered = ticked.clone();
    let due = f.job.run.due_at;
    let calls = Arc::new(AtomicUsize::new(0));
    let ticks = calls.clone();
    let clock = move || {
        let first = ticks.fetch_add(1, Ordering::AcqRel) == 0;
        entered.notify_one();
        crate::scheduler::SchedulerClock {
            at: if first {
                due - ChronoDuration::seconds(15)
            } else {
                due + ChronoDuration::seconds(1)
            },
            awake_ms: if first { 0 } else { 16000 },
            interruption: 0,
            online: true,
        }
    };
    let job = f.controller.clone();
    let timing = ScheduledTiming {
        sample,
        total: Duration::from_secs(10),
        send: Duration::from_secs(2),
        verify: PrimeTimingConfig {
            poll_delay: Duration::from_millis(10),
            max_polls: 3,
            wall_budget: Duration::from_secs(2),
        },
    };
    let worker = tokio::spawn(crate::scheduler::run_with_clock(job, Utc, clock, timing));
    ticked.notified().await;
    f.controller.ops.wakeup.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let db = f.controller.ops.db.as_ref().unwrap();
            let runs = db
                .runs_for_day(
                    due.date_naive(),
                    &std::collections::HashSet::from(["cdx_fake".into()]),
                    Utc::now(),
                )
                .unwrap();
            if runs
                .first()
                .is_some_and(|run| run.status == RunStatus::Confirmed)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.sends.load(Ordering::Acquire), 1);
    f.controller.runtime.signal_shutdown();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.sends.load(Ordering::Acquire), 1);
    assert!(calls.load(Ordering::Acquire) >= 2);
    f.close().await;
}

#[tokio::test]
async fn scheduled_prime_interruption_after_claim_is_unconfirmed_even_after_reconnect() {
    for case in [
        "interrupt_send_resume",
        "interrupt_send_network",
        "interrupt_verify_resume",
        "interrupt_verify_network",
    ] {
        let f = Fixture::new(case).await;
        let timing = ScheduledTiming {
            sample,
            total: Duration::from_secs(10),
            send: Duration::from_secs(2),
            verify: PrimeTimingConfig {
                poll_delay: Duration::from_millis(10),
                max_polls: 3,
                wall_budget: Duration::from_secs(2),
            },
        };
        execute(f.controller.clone(), f.job.clone(), timing).await;
        let run = f
            .controller
            .ops
            .db
            .as_ref()
            .unwrap()
            .runs_for_day(
                f.job.run.due_at.date_naive(),
                &std::collections::HashSet::from(["cdx_fake".into()]),
                Utc::now(),
            )
            .unwrap()
            .remove(0);
        assert_eq!(run.status, RunStatus::Unconfirmed, "{case}");
        assert_eq!(f.sends.load(Ordering::Acquire), 1, "{case}");
        assert!(!run.retryable);
        assert!(run.sent_at.is_some());
        assert!(
            f.controller.recovery.is_online(),
            "network is back before settlement"
        );
        f.close().await;
    }
}
