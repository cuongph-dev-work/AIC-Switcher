use ai_account_switcher_lib::app_state::AppController;
use ai_account_switcher_lib::diagnostics::{DiagnosticBackend, ProbeFuture, ProbeResult};
use ai_account_switcher_lib::models::ops::{
    AlertKind, AssistanceKind, ClearQuery, Counter, DiagnosticQuery, ExportQuery,
    MissingSampleReason, OpsArea, RetryQuery, Rule, RunReason, RunStatus, ScheduleWrite,
    SignedCounter, StorageState, SwitchKind, SwitchQuery, UsageQuery,
};
use ai_account_switcher_lib::models::{
    AccountState, AppEventSink, AppSnapshot, ErrorCode, FailoverEvent, FailoverReason,
    LoginDoneEvent, NavigateTabEvent, PrimeNowDoneEvent, ProxyServerState, QuotaInfo, QuotaWindow,
    StoredCodexAccount, ToolId,
};
use ai_account_switcher_lib::ops_store::{OpsStore, WakeupOutcome};
use ai_account_switcher_lib::proxy::{ProxyRouterState, ProxyServerHandle};
use ai_account_switcher_lib::runtime::{AppLocks, EndpointConfig, ProxyRuntimeState};
use ai_account_switcher_lib::scheduler::{OccurrencePlanner, SchedulerClock};
use ai_account_switcher_lib::store::{Store, StoredState};
use ai_account_switcher_lib::telemetry::{self, Telemetry};
use ai_account_switcher_lib::usage;
use axum::extract::State as AxumState;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, NaiveTime, TimeZone, Timelike, Utc};
use rusqlite::Connection;
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!("aisw-accept-{tag}-{}", Uuid::new_v4())))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct AcceptanceSink {
    alerts: Mutex<Vec<(String, AlertKind)>>,
    ops_areas: Mutex<Vec<OpsArea>>,
}

impl AppEventSink for AcceptanceSink {
    fn notify_ops_alert(&self, id: &str, kind: AlertKind) {
        self.alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id.to_string(), kind));
    }

    fn emit_ops_changed(&self, event: &ai_account_switcher_lib::models::ops::OpsChanged) {
        self.ops_areas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event.area);
    }

    fn emit_snapshot_changed(&self, _snapshot: &AppSnapshot) {}
    fn emit_auto_switched(&self, _event: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _event: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _event: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, _event: &LoginDoneEvent) {}
    fn emit_navigate_tab(&self, _event: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

struct StubDiagnosticBackend;

impl DiagnosticBackend for StubDiagnosticBackend {
    fn cli(&self, _setup: ai_account_switcher_lib::models::CliSetupInfo) -> ProbeFuture {
        Box::pin(async { ProbeResult::pass() })
    }

    fn profile(&self, _path: Option<PathBuf>) -> ProbeFuture {
        Box::pin(async { ProbeResult::pass() })
    }

    fn loopback(
        &self,
        _probe: ai_account_switcher_lib::diagnostics::LoopbackProbe,
    ) -> ProbeFuture {
        Box::pin(async { ProbeResult::pass() })
    }
}

fn write_auth(dir: &Path, access_token: &str, refresh_token: &str, last_refresh: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("auth.json"),
        serde_json::to_vec(&json!({
            "tokens": {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "account_id": "acct_accept"
            },
            "last_refresh": last_refresh
        }))
        .unwrap(),
    )
    .unwrap();
}

fn make_slot(id: &str, name: &str, order: u32, five_pct: f64) -> StoredCodexAccount {
    StoredCodexAccount {
        id: id.into(),
        name: name.into(),
        email: None,
        plan: Some("plus".into()),
        is_default: false,
        order,
        state: AccountState::Idle,
        pool_enabled: true,
        weekly_lock: None,
        quota: Some(QuotaInfo {
            five_hour: QuotaWindow {
                label: "5h".into(),
                remaining_pct: Some(five_pct),
                reset_at: None,
            },
            weekly: QuotaWindow {
                label: "weekly".into(),
                remaining_pct: Some(90.0),
                reset_at: None,
            },
            ..Default::default()
        }),
        last_used_at: None,
    }
}

async fn spawn_isolated_proxy(
    store: &Store,
    state: &StoredState,
    secret: &str,
    endpoints: EndpointConfig,
    db: Option<Arc<OpsStore>>,
    sink: Arc<dyn AppEventSink>,
) -> (
    u16,
    ProxyServerHandle,
    Arc<ProxyRuntimeState>,
    Option<(
        Arc<Telemetry>,
        tokio::task::JoinHandle<()>,
    )>,
) {
    let listener = ProxyServerHandle::bind_loopback(0).await.unwrap();
    let bound_port = listener.local_addr().unwrap().port();
    let mut runtime = ProxyRuntimeState::from_stored(state, secret.to_string());
    runtime.set_lan_state_force(false, bound_port, Vec::new(), None);
    runtime.set_status(ProxyServerState::Running, None);
    if let Some(first) = state.codex_accounts.first() {
        runtime.set_serving_id(Some(first.id.clone()));
    }
    runtime.endpoints = endpoints;
    let runtime = Arc::new(runtime);

    let telemetry_handles = if let Some(db) = db {
        let (producer, writer) = Telemetry::channel(db);
        assert!(runtime.telemetry.set(producer.clone()).is_ok());
        let writer_handle = tokio::spawn(writer.run(
            Arc::new(|| HashSet::from(["gpt-5.4".into()])),
            Arc::new(|| {}),
        ));
        Some((producer, writer_handle))
    } else {
        None
    };

    let router_state = ProxyRouterState::new(
        store.clone(),
        Arc::clone(&runtime),
        Arc::new(AppLocks::default()),
        sink,
    )
    .unwrap();
    let handle = ProxyServerHandle::spawn_with_listener(listener, router_state);
    (bound_port, handle, runtime, telemetry_handles)
}

#[derive(Clone)]
struct Accept1MockState {
    calls: Arc<AtomicUsize>,
    fail_b_with_429: Arc<AtomicBool>,
}

#[tokio::test]
async fn acceptance_1_two_slot_session_failover_and_missing_sample_switch() {
    let temp = TempRoot::new("1");
    let store = Store::for_test(temp.path().to_path_buf()).unwrap();

    let mock_state = Accept1MockState {
        calls: Arc::new(AtomicUsize::new(0)),
        fail_b_with_429: Arc::new(AtomicBool::new(false)),
    };
    let upstream = Router::new()
        .route(
            "/backend-api/codex/responses",
            post(
                |AxumState(st): AxumState<Accept1MockState>, headers: HeaderMap| async move {
                    let hit = st.calls.fetch_add(1, Ordering::AcqRel) + 1;
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth.contains("accept_tok_a") {
                        let (inp, cached, out) = if hit == 1 {
                            (10_000, 8_000, 200)
                        } else {
                            (12_000, 6_000, 100)
                        };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "id": format!("resp_{hit}"),
                                "output": [],
                                "usage": {
                                    "input_tokens": inp,
                                    "cached_input_tokens": cached,
                                    "output_tokens": out
                                }
                            })),
                        )
                            .into_response()
                    } else if auth.contains("accept_tok_b") {
                        if st.fail_b_with_429.load(Ordering::Acquire) {
                            (
                                StatusCode::TOO_MANY_REQUESTS,
                                Json(json!({
                                    "error": { "message": "rate limit" }
                                })),
                            )
                                .into_response()
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "id": format!("resp_{hit}"),
                                    "output": [],
                                    "usage": {
                                        "input_tokens": 11_000,
                                        "cached_input_tokens": 2_000,
                                        "output_tokens": 300
                                    }
                                })),
                            )
                                .into_response()
                        }
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                },
            ),
        )
        .with_state(mock_state.clone());

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream).await;
    });

    let mut state = StoredState::default();
    state.proxy_config.failover_remaining_pct = 20;
    state.settings.auto_refresh_codex_oauth = false;
    state.model_registry.models = vec!["gpt-5.4".into()];
    state.codex_accounts = vec![
        make_slot("cdx_accept_a", "Accept A", 1, 90.0),
        make_slot("cdx_accept_b", "Accept B", 2, 90.0),
    ];
    store.save_state(&state).unwrap();
    write_auth(
        &store.account_dir(&ToolId::Codex, "cdx_accept_a").unwrap(),
        "accept_tok_a",
        "accept_ref_a",
        "2026-12-17T00:00:00Z",
    );
    write_auth(
        &store.account_dir(&ToolId::Codex, "cdx_accept_b").unwrap(),
        "accept_tok_b",
        "accept_ref_b",
        "2026-12-17T00:00:00Z",
    );

    let db = Arc::new(OpsStore::open(&store).unwrap());
    let sink = Arc::new(AcceptanceSink::default());
    let endpoints = EndpointConfig {
        codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
        ..Default::default()
    };
    let secret = "aisw_AcceptOneSecretKey12345678";
    let (proxy_port, mut handle, runtime, tel) =
        spawn_isolated_proxy(&store, &state, secret, endpoints, Some(db.clone()), sink.clone())
            .await;
    let (producer, writer_handle) = tel.unwrap();
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{proxy_port}/v1/responses");

    // Request 1 -> slot A (10,000 in / 8,000 cached)
    let r1 = client
        .post(&url)
        .bearer_auth(secret)
        .json(&json!({
            "model": "gpt-5.4",
            "stream": false,
            "input": "turn 1",
            "metadata": { "session_id": "sess_accept_1" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Exhaust slot A below failover_remaining_pct=20 so Fill-first switches to slot B
    store
        .update_state(|st| {
            let slot_a = st
                .codex_accounts
                .iter_mut()
                .find(|a| a.id == "cdx_accept_a")
                .unwrap();
            slot_a.quota.as_mut().unwrap().five_hour.remaining_pct = Some(5.0);
            Ok(())
        })
        .unwrap();

    // Request 2 -> slot B (11,000 in / 2,000 cached)
    let r2 = client
        .post(&url)
        .bearer_auth(secret)
        .json(&json!({
            "model": "gpt-5.4",
            "stream": false,
            "input": "turn 2",
            "metadata": { "session_id": "sess_accept_1" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // Restore slot A quota and make upstream reject slot B with 429 -> failover B -> A
    store
        .update_state(|st| {
            let slot_a = st
                .codex_accounts
                .iter_mut()
                .find(|a| a.id == "cdx_accept_a")
                .unwrap();
            slot_a.quota.as_mut().unwrap().five_hour.remaining_pct = Some(85.0);
            Ok(())
        })
        .unwrap();
    mock_state.fail_b_with_429.store(true, Ordering::Release);

    let r3 = client
        .post(&url)
        .bearer_auth(secret)
        .json(&json!({
            "model": "gpt-5.4",
            "stream": false,
            "input": "turn 3",
            "metadata": { "session_id": "sess_accept_1" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);

    // Record an idle Serving switch (no paired session samples)
    {
        let job = producer.begin().unwrap();
        assert!(job.publish_serving(&FailoverEvent {
            from_account_id: "cdx_accept_a".into(),
            from_account_name: "Accept A".into(),
            to_account_id: Some("cdx_accept_b".into()),
            to_account_name: Some("Accept B".into()),
            reason: FailoverReason::QuotaThreshold,
            timestamp: Utc::now().to_rfc3339(),
        }));
    }

    assert!(producer.shutdown().await);
    writer_handle.await.unwrap();
    handle.stop().await;
    upstream_handle.abort();
    drop(runtime);

    let from = Utc::now() - ChronoDuration::hours(1);
    let to = Utc::now() + ChronoDuration::hours(1);
    let view = usage::get_usage(
        &db,
        &UsageQuery {
            from,
            to,
            account_id: None,
            model: None,
            offset: None,
        },
    )
    .unwrap();

    assert_eq!(mock_state.calls.load(Ordering::Acquire), 4);
    assert_eq!(view.summary.requests, Counter(3));
    assert_eq!(view.summary.successes, Counter(3));
    assert_eq!(view.summary.attempts, Counter(4));
    assert_eq!(view.summary.retries, Counter(0));
    assert_eq!(view.summary.failovers, Counter(1));
    assert_eq!(view.summary.input, Some(Counter(33_000)));
    assert_eq!(view.summary.cached, Some(Counter(16_000)));
    assert_eq!(view.summary.uncached, Some(Counter(17_000)));
    let expected_hit = (16_000.0 / 33_000.0) * 100.0;
    assert!(
        (view.summary.hit_pct.unwrap() - expected_hit).abs() < 0.1,
        "unexpected hit_pct: {:?}",
        view.summary.hit_pct
    );

    let sw_a_to_b = view
        .switches
        .iter()
        .find(|sw| {
            sw.kind == SwitchKind::Session
                && sw.from_slot.as_deref() == Some("cdx_accept_a")
                && sw.to_slot.as_deref() == Some("cdx_accept_b")
        })
        .expect("expected A -> B session switch");
    let sw_serving = view
        .switches
        .iter()
        .find(|sw| sw.kind == SwitchKind::Serving)
        .expect("expected idle serving switch");

    drop(db);
    let ctrl = AppController::new(store.clone(), sink);
    let detail_session = ctrl
        .get_switch_detail(SwitchQuery {
            switch_id: sw_a_to_b.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(detail_session.delta_uncached, Some(SignedCounter(7_000)));
    assert_eq!(detail_session.before.as_ref().unwrap().cached, Some(Counter(8_000)));
    assert_eq!(detail_session.after.as_ref().unwrap().cached, Some(Counter(2_000)));
    let hit_pp = detail_session.delta_hit_pp.unwrap();
    assert!((hit_pp - (-61.82)).abs() < 0.1, "unexpected delta_hit_pp: {hit_pp}");

    let detail_serving = ctrl
        .get_switch_detail(SwitchQuery {
            switch_id: sw_serving.id.clone(),
        })
        .await
        .unwrap();
    assert!(detail_serving.before.is_none());
    assert!(detail_serving.after.is_none());
    assert_eq!(detail_serving.reason, Some(MissingSampleReason::ServingOnly));

    ctrl.shutdown_gracefully().await;
}

#[tokio::test]
async fn acceptance_2_tray_schedule_sleep_offline_recovery_and_shutdown() {
    let temp = TempRoot::new("2");
    let store = Store::for_test(temp.path().to_path_buf()).unwrap();
    let mut state = StoredState::default();
    state.settings.minimize_to_tray_on_close = true;
    state.codex_accounts = vec![
        make_slot("cdx_sched_a", "Sched A", 0, 80.0),
        make_slot("cdx_sched_b", "Sched B", 1, 80.0),
    ];
    store.save_state(&state).unwrap();

    let sink = Arc::new(AcceptanceSink::default());
    let ctrl = AppController::new(store.clone(), sink.clone());
    telemetry::start_app_worker(&ctrl);
    assert!(ctrl.should_minimize_to_tray_on_close());

    // Save two rules through AppController IPC boundary & verify CAS conflict rejection
    let local_now = Utc::now().with_timezone(&Local);
    let current_naive = local_now.date_naive().and_time(
        NaiveTime::from_hms_opt(local_now.hour(), local_now.minute(), 0).unwrap(),
    );
    let due_now_utc = Local
        .from_local_datetime(&current_naive)
        .single()
        .unwrap()
        .with_timezone(&Utc);
    let weekday = local_now.date_naive().weekday().number_from_monday() as u8;

    let rule_live_id = Uuid::new_v4().to_string();
    let rule_unconf_id = Uuid::new_v4().to_string();
    let saved = ctrl
        .save_schedule(ScheduleWrite {
            expected_revision: Counter(0),
            rules: vec![
                Rule {
                    id: rule_live_id.clone(),
                    account_id: "cdx_sched_a".into(),
                    enabled: true,
                    days: vec![weekday],
                    time: format!("{:02}:{:02}", local_now.hour(), local_now.minute()),
                },
                Rule {
                    id: rule_unconf_id.clone(),
                    account_id: "cdx_sched_b".into(),
                    enabled: true,
                    days: vec![weekday],
                    time: format!("{:02}:{:02}", local_now.hour(), local_now.minute()),
                },
            ],
        })
        .await
        .unwrap();
    assert_eq!(saved.revision, Counter(1));

    let stale_err = ctrl
        .save_schedule(ScheduleWrite {
            expected_revision: Counter(0),
            rules: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::ErrConflict);

    // Clear through AppController first (revision 2) so seeding via OpsStore resets effective_from cleanly
    let cleared_sched = ctrl
        .save_schedule(ScheduleWrite {
            expected_revision: Counter(1),
            rules: vec![],
        })
        .await
        .unwrap();
    assert_eq!(cleared_sched.revision, Counter(2));

    // Prepare controlled effective_from (1m before due_now_utc) on OpsStore directly to test TodayView + retry_wakeup
    let db = Arc::clone(ctrl.ops.db.as_ref().unwrap());
    let accounts = HashSet::from(["cdx_sched_a".to_string(), "cdx_sched_b".to_string()]);
    let seeded_snap = db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(2),
                rules: saved.rules.clone(),
            },
            &accounts,
            due_now_utc - ChronoDuration::minutes(2),
        )
        .unwrap();

    // Create a preflight-failed run visible in TodayView and verify retry_wakeup -> Queued
    let run_preflight = db
        .insert_occurrence(
            &ai_account_switcher_lib::ops_store::RunCandidate {
                revision: seeded_snap.revision,
                rule_id: rule_live_id.clone(),
                due_at: due_now_utc,
                local_date: local_now.date_naive(),
                missed: false,
            },
            &accounts,
            due_now_utc + ChronoDuration::seconds(5),
        )
        .unwrap()
        .unwrap();
    assert!(db
        .begin_wakeup(&run_preflight.id, &accounts, due_now_utc + ChronoDuration::seconds(6))
        .unwrap()
        .is_some());
    assert!(db
        .finish_wakeup(
            &run_preflight.id,
            WakeupOutcome::PreflightFailed,
            due_now_utc + ChronoDuration::seconds(7),
        )
        .unwrap());

    // Create a post-claim Unconfirmed run -> retry_wakeup must reject replay
    let run_unconf = db
        .insert_occurrence(
            &ai_account_switcher_lib::ops_store::RunCandidate {
                revision: seeded_snap.revision,
                rule_id: rule_unconf_id.clone(),
                due_at: due_now_utc,
                local_date: local_now.date_naive(),
                missed: false,
            },
            &accounts,
            due_now_utc + ChronoDuration::seconds(5),
        )
        .unwrap()
        .unwrap();
    assert!(db
        .begin_wakeup(&run_unconf.id, &accounts, due_now_utc + ChronoDuration::seconds(6))
        .unwrap()
        .is_some());
    assert!(db
        .claim_wakeup(&run_unconf.id, &accounts, due_now_utc + ChronoDuration::seconds(7))
        .unwrap());
    assert!(db
        .mark_wakeup_sent(&run_unconf.id, due_now_utc + ChronoDuration::seconds(8))
        .unwrap());
    assert!(db
        .finish_wakeup(
            &run_unconf.id,
            WakeupOutcome::Unconfirmed,
            due_now_utc + ChronoDuration::seconds(9),
        )
        .unwrap());

    let today = ctrl.get_today().await.unwrap();
    assert!(today
        .runs
        .iter()
        .any(|r| r.id == run_preflight.id && r.status == RunStatus::Failed && r.retryable));
    let retried = ctrl
        .retry_wakeup(RetryQuery {
            run_id: run_preflight.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(retried.status, RunStatus::Queued);

    let replay_denied = ctrl
        .retry_wakeup(RetryQuery {
            run_id: run_unconf.id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(replay_denied.code, ErrorCode::ErrInvalidState);

    // Deterministic OccurrencePlanner test across continuous online -> sleep/offline -> reconnect (no catch-up)
    let sched_root = TempRoot::new("2-planner");
    let sched_store = Store::for_test(sched_root.path().to_path_buf()).unwrap();
    let sched_db = OpsStore::open(&sched_store).unwrap();
    let t_base = DateTime::parse_from_rfc3339("2026-12-17T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc); // Thursday (weekday 4)
    let due_rule_id = Uuid::new_v4().to_string();
    let sleep_rule_id = Uuid::new_v4().to_string();
    let plan_accounts = HashSet::from(["cdx_sched_a".to_string(), "cdx_sched_b".to_string()]);
    let snap = sched_db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(0),
                rules: vec![
                    Rule {
                        id: due_rule_id.clone(),
                        account_id: "cdx_sched_a".into(),
                        enabled: true,
                        days: vec![4],
                        time: "08:05".into(),
                    },
                    Rule {
                        id: sleep_rule_id.clone(),
                        account_id: "cdx_sched_b".into(),
                        enabled: true,
                        days: vec![4],
                        time: "10:00".into(),
                    },
                ],
            },
            &plan_accounts,
            t_base,
        )
        .unwrap();

    let mut planner = OccurrencePlanner::default();
    let mut sends = 0u32;
    let t1 = t_base + ChronoDuration::minutes(4) + ChronoDuration::seconds(30); // 08:04:30
    assert!(planner
        .plan(
            &snap,
            SchedulerClock {
                at: t1,
                awake_ms: 100_000,
                interruption: 0,
                online: true,
            },
            &Utc,
        )
        .unwrap()
        .is_empty());

    let t2 = t_base + ChronoDuration::minutes(5) + ChronoDuration::seconds(10); // 08:05:10 (+40s <= 61s)
    let cands_due = planner
        .plan(
            &snap,
            SchedulerClock {
                at: t2,
                awake_ms: 140_000,
                interruption: 0,
                online: true,
            },
            &Utc,
        )
        .unwrap();
    assert!(!planner.continuity_lost());
    assert_eq!(cands_due.len(), 1);
    assert!(!cands_due[0].missed);

    let due_run = sched_db
        .insert_occurrence(&cands_due[0], &plan_accounts, t2)
        .unwrap()
        .unwrap();
    assert!(sched_db.begin_wakeup(&due_run.id, &plan_accounts, t2).unwrap().is_some());
    assert!(sched_db.claim_wakeup(&due_run.id, &plan_accounts, t2).unwrap());
    sends += 1;
    // Duplicate claim fails cleanly -> single-send invariant preserved
    assert!(!sched_db.claim_wakeup(&due_run.id, &plan_accounts, t2).unwrap());
    assert_eq!(sends, 1);
    assert!(sched_db.mark_wakeup_sent(&due_run.id, t2).unwrap());
    assert!(sched_db.verify_wakeup(&due_run.id).unwrap());
    assert!(sched_db.finish_wakeup(&due_run.id, WakeupOutcome::Confirmed, t2).unwrap());

    // Simulate sleep + offline gap across 10:00:00 then online recovery at 11:00:00
    let t_sleep_jump = DateTime::parse_from_rfc3339("2026-12-17T10:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let offline_cands = planner
        .plan(
            &snap,
            SchedulerClock {
                at: t_sleep_jump,
                awake_ms: 175_000, // wall elapsed ~2h25m while awake only +5s
                interruption: 1,
                online: false,
            },
            &Utc,
        )
        .unwrap();
    assert!(planner.continuity_lost());
    let sleep_cand = offline_cands
        .iter()
        .find(|c| c.rule_id == sleep_rule_id)
        .expect("missed sleep candidate expected");
    assert!(sleep_cand.missed);
    let skipped = sched_db
        .insert_occurrence(sleep_cand, &plan_accounts, t_sleep_jump)
        .unwrap()
        .unwrap();
    assert_eq!(skipped.status, RunStatus::Skipped);
    assert_eq!(skipped.reason, Some(RunReason::Missed));

    let t_reconnect = t_sleep_jump + ChronoDuration::minutes(30);
    let reconnect_cands = planner
        .plan(
            &snap,
            SchedulerClock {
                at: t_reconnect,
                awake_ms: 200_000,
                interruption: 2,
                online: true,
            },
            &Utc,
        )
        .unwrap();
    // Re-inserting missed candidate does nothing, and total sends remains strictly 1 (no catch-up send)
    for c in &reconnect_cands {
        if c.rule_id == sleep_rule_id {
            assert!(sched_db
                .insert_occurrence(c, &plan_accounts, t_reconnect)
                .unwrap()
                .is_none());
        }
    }
    assert_eq!(sends, 1);

    // Clean full exit stops worker tasks
    ctrl.shutdown_gracefully().await;
    assert!(*ctrl.runtime.subscribe_shutdown().borrow());
}

#[tokio::test]
async fn acceptance_3_redaction_no_marker_leaks_and_clear_reopen() {
    let prompt_canary = "CANARY_PROMPT_BODY_991188";
    let reply_canary = "CANARY_MODEL_REPLY_772266";
    let session_canary = "CANARY_RAW_SESSION_ID_554433";
    let bearer_canary = "CANARY_BEARER_SECRET_332211";
    let proxy_key_canary = "aisw_CANARY_PROXY_KEY_110099";
    let all_canaries = [
        prompt_canary,
        reply_canary,
        session_canary,
        bearer_canary,
        proxy_key_canary,
    ];

    let temp = TempRoot::new("3");
    let store = Store::for_test(temp.path().to_path_buf()).unwrap();

    let upstream = Router::new().route(
        "/backend-api/codex/responses",
        post(move || async move {
            (
                StatusCode::OK,
                Json(json!({
                    "id": "resp_canary",
                    "output": [
                        { "type": "message", "content": [{ "type": "output_text", "text": reply_canary }] }
                    ],
                    "usage": { "input_tokens": 120, "cached_input_tokens": 30, "output_tokens": 15 }
                })),
            )
                .into_response()
        }),
    );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream).await;
    });

    let mut state = StoredState::default();
    state.settings.auto_refresh_codex_oauth = false;
    state.model_registry.models = vec!["gpt-5.4".into()];
    state.codex_accounts = vec![make_slot("cdx_red_a", "Red A", 0, 90.0)];
    store.save_state(&state).unwrap();
    write_auth(
        &store.account_dir(&ToolId::Codex, "cdx_red_a").unwrap(),
        bearer_canary,
        "ref_canary",
        "2026-12-17T00:00:00Z",
    );

    let db = Arc::new(OpsStore::open(&store).unwrap());
    let sink = Arc::new(AcceptanceSink::default());
    let endpoints = EndpointConfig {
        codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
        ..Default::default()
    };
    let (proxy_port, mut handle, runtime, tel) = spawn_isolated_proxy(
        &store,
        &state,
        proxy_key_canary,
        endpoints,
        Some(db.clone()),
        sink.clone(),
    )
    .await;
    let (producer, writer_handle) = tel.unwrap();
    let resp = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{proxy_port}/v1/responses"))
        .bearer_auth(proxy_key_canary)
        .header("x-session-id", session_canary)
        .json(&json!({
            "model": "gpt-5.4",
            "stream": false,
            "input": prompt_canary,
            "instructions": prompt_canary,
            "metadata": { "session_id": session_canary }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    assert!(producer.shutdown().await);
    writer_handle.await.unwrap();
    handle.stop().await;
    upstream_handle.abort();
    drop(runtime);
    drop(db);

    let mut ctrl = AppController::new(store.clone(), sink.clone());
    ctrl.diagnostic_backend = Some(Arc::new(StubDiagnosticBackend));

    // Persist 1 rule and 1 claimed/confirmed wakeup run to ensure clear_telemetry retains schedule & runs
    let t0 = DateTime::parse_from_rfc3339("2026-12-17T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let rule_id = Uuid::new_v4().to_string();
    let accounts = HashSet::from(["cdx_red_a".to_string()]);
    let snap = ctrl
        .ops
        .db
        .as_ref()
        .unwrap()
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(0),
                rules: vec![Rule {
                    id: rule_id.clone(),
                    account_id: "cdx_red_a".into(),
                    enabled: true,
                    days: vec![4],
                    time: "08:00".into(),
                }],
            },
            &accounts,
            t0 - ChronoDuration::minutes(1),
        )
        .unwrap();
    let run_done = ctrl
        .ops
        .db
        .as_ref()
        .unwrap()
        .insert_occurrence(
            &ai_account_switcher_lib::ops_store::RunCandidate {
                revision: snap.revision,
                rule_id: rule_id.clone(),
                due_at: t0,
                local_date: t0.date_naive(),
                missed: false,
            },
            &accounts,
            t0,
        )
        .unwrap()
        .unwrap();
    ctrl.ops.db.as_ref().unwrap().begin_wakeup(&run_done.id, &accounts, t0).unwrap();
    ctrl.ops.db.as_ref().unwrap().claim_wakeup(&run_done.id, &accounts, t0).unwrap();
    ctrl.ops.db.as_ref().unwrap().mark_wakeup_sent(&run_done.id, t0).unwrap();
    ctrl.ops.db.as_ref().unwrap().verify_wakeup(&run_done.id).unwrap();
    ctrl.ops
        .db
        .as_ref()
        .unwrap()
        .finish_wakeup(&run_done.id, WakeupOutcome::Confirmed, t0)
        .unwrap();

    let diag = ctrl
        .run_diagnostics(DiagnosticQuery { account_id: None })
        .await
        .unwrap();
    let diag_json = serde_json::to_string(&diag).unwrap();
    let export_view = ctrl
        .export_usage(ExportQuery {
            from: Utc::now() - ChronoDuration::hours(1),
            to: Utc::now() + ChronoDuration::hours(1),
            account_id: None,
            model: None,
        })
        .await
        .unwrap();
    let export_json = serde_json::to_string(&export_view).unwrap();
    let mut assistance_texts = Vec::new();
    for kind in [
        AssistanceKind::Install,
        AssistanceKind::Import,
        AssistanceKind::Provider,
        AssistanceKind::Synara,
        AssistanceKind::Troubleshoot,
        AssistanceKind::Report,
    ] {
        assistance_texts.push(
            ctrl.prepare_assistance(ai_account_switcher_lib::models::ops::AssistanceQuery {
                kind,
                account_id: None,
            })
            .await
            .unwrap()
            .text,
        );
    }

    // Scan SQLite DB/WAL/SHM bytes, api_usage.json, ExportView, diagnostics, and Ask AI texts for canaries
    for suffix in ["", "-wal", "-shm"] {
        let p = store.root().join(format!("ops.db{suffix}"));
        if p.exists() {
            let bytes = fs::read(&p).unwrap();
            for canary in all_canaries {
                assert!(
                    !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                    "Canary {canary} leaked into {p:?}"
                );
            }
        }
    }
    if store.api_usage_path().exists() {
        let api_usage = fs::read_to_string(store.api_usage_path()).unwrap();
        for canary in all_canaries {
            assert!(!api_usage.contains(canary));
        }
    }
    for text in [diag_json, export_json].into_iter().chain(assistance_texts) {
        for canary in all_canaries {
            assert!(!text.contains(canary), "Canary {canary} leaked into output: {text}");
        }
    }

    // Clear telemetry, shutdown, reopen fresh controller -> telemetry empty while schedule + dedup run persist
    let cleared = ctrl.clear_telemetry(ClearQuery { confirm: true }).await.unwrap();
    assert!(cleared.epoch >= Counter(1));
    ctrl.shutdown_gracefully().await;
    drop(ctrl);

    let reopened = AppController::new(store.clone(), sink);
    let after_usage = reopened
        .get_usage(UsageQuery {
            from: Utc::now() - ChronoDuration::hours(1),
            to: Utc::now() + ChronoDuration::hours(1),
            account_id: None,
            model: None,
            offset: None,
        })
        .await
        .unwrap();
    assert_eq!(after_usage.summary.requests, Counter(0));
    assert!(after_usage.switches.is_empty());

    let reopened_db = reopened.ops.db.as_ref().unwrap();
    let sched_after = reopened_db.schedule_snapshot().unwrap();
    assert_eq!(sched_after.rules.len(), 1);
    let runs_after = reopened_db.runs_for_day(t0.date_naive(), &accounts, t0).unwrap();
    assert_eq!(runs_after.len(), 1);
    assert!(reopened_db
        .insert_occurrence(
            &ai_account_switcher_lib::ops_store::RunCandidate {
                revision: sched_after.revision,
                rule_id,
                due_at: t0,
                local_date: t0.date_naive(),
                missed: false,
            },
            &accounts,
            t0,
        )
        .unwrap()
        .is_none());

    reopened.shutdown_gracefully().await;
}

#[tokio::test]
async fn acceptance_4_locked_or_corrupt_ops_db_keeps_proxy_alive_and_blocks_autosend() {
    // Subcase A: Future schema version rollback intact + corrupt ops.db leaves Today Unavailable while proxy serves 200 OK
    let temp = TempRoot::new("4-corrupt");
    let store = Store::for_test(temp.path().to_path_buf()).unwrap();
    let mut state = StoredState::default();
    state.settings.auto_refresh_codex_oauth = false;
    state.model_registry.models = vec!["gpt-5.4".into()];
    state.codex_accounts = vec![make_slot("cdx_corrupt_a", "Corrupt A", 0, 90.0)];
    store.save_state(&state).unwrap();
    write_auth(
        &store.account_dir(&ToolId::Codex, "cdx_corrupt_a").unwrap(),
        "corrupt_tok_a",
        "corrupt_ref_a",
        "2026-12-17T00:00:00Z",
    );

    {
        let conn = Connection::open(store.ops_db_path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE legacy_guard(v INTEGER NOT NULL);
             INSERT INTO legacy_guard(v) VALUES (42);
             PRAGMA user_version = 999;",
        )
        .unwrap();
    }
    let future_err = OpsStore::open(&store).err().expect("future schema version must fail");
    assert_eq!(future_err.code, ErrorCode::ErrInvalidState);
    {
        let verify_conn = Connection::open(store.ops_db_path()).unwrap();
        let ver: u32 = verify_conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        let val: i64 = verify_conn.query_row("SELECT v FROM legacy_guard", [], |r| r.get(0)).unwrap();
        assert_eq!(ver, 999);
        assert_eq!(val, 42);
    }

    // Overwrite ops.db with garbage bytes
    fs::write(store.ops_db_path(), b"not-a-valid-sqlite-database").unwrap();
    let sink = Arc::new(AcceptanceSink::default());
    let ctrl = AppController::new(store.clone(), sink.clone());
    assert!(ctrl.ops.db.is_none());
    let today = ctrl.get_today().await.unwrap();
    assert_eq!(today.storage, StorageState::Unavailable);
    assert!(today.rules.is_empty());

    // Proxy continues serving /health and /v1/responses even without ops.db
    let upstream = Router::new().route(
        "/backend-api/codex/responses",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({"id":"ok_corrupt","output":[],"usage":{"input_tokens":10,"output_tokens":5}})),
            )
                .into_response()
        }),
    );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = upstream_listener.local_addr().unwrap().port();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream).await;
    });
    let secret = "aisw_CorruptDbProxyKey123456789";
    let (proxy_port, mut handle, runtime, _) = spawn_isolated_proxy(
        &store,
        &state,
        secret,
        EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{mock_port}/backend-api/codex/responses"),
            ..Default::default()
        },
        None,
        sink.clone(),
    )
    .await;
    let client = reqwest::Client::new();
    let health = client
        .get(format!("http://127.0.0.1:{proxy_port}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let proxied = client
        .post(format!("http://127.0.0.1:{proxy_port}/v1/responses"))
        .bearer_auth(secret)
        .json(&json!({"model":"gpt-5.4","stream":false,"input":"hello"}))
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), StatusCode::OK);
    handle.stop().await;
    upstream_handle.abort();
    drop(runtime);
    ctrl.shutdown_gracefully().await;

    // Subcase B: Exclusively locked ops.db blocks write/claim (ErrInvalidState) without blocking proxy
    let lock_temp = TempRoot::new("4-locked");
    let lock_store = Store::for_test(lock_temp.path().to_path_buf()).unwrap();
    lock_store.save_state(&state).unwrap();
    write_auth(
        &lock_store.account_dir(&ToolId::Codex, "cdx_corrupt_a").unwrap(),
        "corrupt_tok_a",
        "corrupt_ref_a",
        "2026-12-17T00:00:00Z",
    );
    let lock_db = Arc::new(OpsStore::open(&lock_store).unwrap());
    let accounts = HashSet::from(["cdx_corrupt_a".to_string()]);
    let rule_id = Uuid::new_v4().to_string();
    let t0 = DateTime::parse_from_rfc3339("2026-12-17T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let snap = lock_db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(0),
                rules: vec![Rule {
                    id: rule_id.clone(),
                    account_id: "cdx_corrupt_a".into(),
                    enabled: true,
                    days: vec![4],
                    time: "08:00".into(),
                }],
            },
            &accounts,
            t0 - ChronoDuration::minutes(1),
        )
        .unwrap();
    let run = lock_db
        .insert_occurrence(
            &ai_account_switcher_lib::ops_store::RunCandidate {
                revision: snap.revision,
                rule_id,
                due_at: t0,
                local_date: t0.date_naive(),
                missed: false,
            },
            &accounts,
            t0,
        )
        .unwrap()
        .unwrap();
    lock_db.begin_wakeup(&run.id, &accounts, t0).unwrap();

    let lock_upstream = Router::new().route(
        "/backend-api/codex/responses",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({"id":"ok_locked","output":[],"usage":{"input_tokens":12,"output_tokens":4}})),
            )
                .into_response()
        }),
    );
    let lock_upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lock_mock_port = lock_upstream_listener.local_addr().unwrap().port();
    let lock_upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(lock_upstream_listener, lock_upstream).await;
    });
    let lock_secret = "aisw_LockedDbProxyKey1234567890";
    let (lock_proxy_port, mut lock_handle, lock_runtime, lock_tel) = spawn_isolated_proxy(
        &lock_store,
        &state,
        lock_secret,
        EndpointConfig {
            codex_responses_url: format!("http://127.0.0.1:{lock_mock_port}/backend-api/codex/responses"),
            ..Default::default()
        },
        Some(Arc::clone(&lock_db)),
        sink,
    )
    .await;
    let (lock_producer, lock_writer_handle) = lock_tel.unwrap();

    let lock_conn = Connection::open(lock_store.ops_db_path()).unwrap();
    lock_conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let save_err = lock_db
        .save_schedule(
            &ScheduleWrite {
                expected_revision: Counter(1),
                rules: vec![],
            },
            &accounts,
            t0,
        )
        .unwrap_err();
    assert_eq!(save_err.code, ErrorCode::ErrInvalidState);
    let claim_err = lock_db.claim_wakeup(&run.id, &accounts, t0).unwrap_err();
    assert_eq!(claim_err.code, ErrorCode::ErrInvalidState);

    let locked_proxied = client
        .post(format!("http://127.0.0.1:{lock_proxy_port}/v1/responses"))
        .bearer_auth(lock_secret)
        .json(&json!({"model":"gpt-5.4","stream":false,"input":"still serves"}))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_proxied.status(), StatusCode::OK);

    drop(lock_conn);
    assert!(lock_producer.shutdown().await);
    lock_writer_handle.await.unwrap();
    lock_handle.stop().await;
    lock_upstream_handle.abort();
    drop(lock_runtime);
    drop(lock_db);

    // Subcase C: Clean rollback isolation (removing ops.db* leaves state.json intact)
    let state_bytes_before = fs::read(store.state_path()).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(store.root().join(format!("ops.db{suffix}")));
    }
    let state_bytes_after = fs::read(store.state_path()).unwrap();
    assert_eq!(state_bytes_before, state_bytes_after);
    let reloaded = store.load_state_resilient().unwrap();
    assert!(!reloaded.was_corrupt);
    assert_eq!(reloaded.state.codex_accounts.len(), 1);
    assert_eq!(reloaded.state.codex_accounts[0].id, "cdx_corrupt_a");
}
