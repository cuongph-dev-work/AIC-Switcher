use super::*;
use crate::models::*;
use crate::store::{Store, StoredState};
use axum::{routing::get, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::json;
use std::sync::atomic::AtomicUsize;

#[derive(Default)]
struct Sink;
impl AppEventSink for Sink {
    fn emit_snapshot_changed(&self, _: &AppSnapshot) {}
    fn emit_auto_switched(&self, _: &FailoverEvent) {}
    fn emit_prime_now_done(&self, _: &PrimeNowDoneEvent) {}
    fn emit_codex_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_agy_login_done(&self, _: &LoginDoneEvent) {}
    fn emit_navigate_tab(&self, _: &NavigateTabEvent) {}
    fn rebuild_tray(&self) {}
}

fn sample(uptime_ms: u64, active_ms: u64, online: bool) -> PlatformSample {
    PlatformSample {
        uptime_ms,
        active_ms,
        online: Some(online),
    }
}

#[tokio::test(start_paused = true)]
async fn signals_coalesce_and_do_not_rearm_while_running() {
    let recovery = Recovery::default();
    let start = Instant::now();
    assert!(!recovery.observe(sample(0, 0, true), start));
    assert!(recovery.claim_episode(start + COALESCE).is_none());
    recovery.observe(sample(120_000, 1000, true), start);
    assert!(recovery
        .claim_episode(start + Duration::from_secs(9))
        .is_none());
    assert!(recovery.observe(sample(121_000, 2000, false), start + Duration::from_secs(1)));
    recovery.observe(sample(122_000, 3000, true), start + Duration::from_secs(2));
    assert_eq!(
        recovery.claim_episode(start + Duration::from_secs(12)),
        Some(start + Duration::from_secs(2))
    );
    recovery.observe(sample(300_000, 4000, true), start + Duration::from_secs(13));
    recovery.finish_episode();
    assert!(recovery
        .claim_episode(start + Duration::from_secs(99))
        .is_none());
    assert_eq!(recovery.interruption_epoch(), 3);
}

#[test]
fn ordinary_ticks_and_clock_noise_do_not_start_recovery() {
    let recovery = Recovery::default();
    let start = Instant::now();
    recovery.observe(sample(0, 0, true), start);
    for tick in 1..100 {
        recovery.observe(
            sample(tick * 1000, tick * 1000 - 10, true),
            start + Duration::from_secs(tick),
        );
    }
    assert!(recovery
        .claim_episode(start + Duration::from_secs(120))
        .is_none());
    assert_eq!(recovery.interruption_epoch(), 0);
}

fn fixture(port: u16) -> (Arc<AppController>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("aisw-recovery-{}", uuid::Uuid::new_v4()));
    let store = Store::for_test(dir.clone()).unwrap();
    let mut state = StoredState::default();
    state.settings.auto_start_proxy = false;
    state.proxy_config.port = port;
    store.save_state(&state).unwrap();
    (Arc::new(AppController::new(store, Arc::new(Sink))), dir)
}

#[tokio::test]
async fn manual_stop_does_not_probe_a_foreign_listener_or_bind() {
    let foreign = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (controller, dir) = fixture(foreign.local_addr().unwrap().port());
    let mut bind = true;
    assert!(proxy_health(&controller, &mut bind).await == Health::Healthy);
    assert!(bind);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), foreign.accept())
            .await
            .is_err()
    );
    assert!(controller.proxy_handle.read().await.is_none());
    assert!(!controller.runtime.proxy_desired.load(Ordering::Acquire));
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn foreign_port_is_terminal_and_never_receives_a_key() {
    let foreign = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut controller, dir) = fixture(foreign.local_addr().unwrap().port());
    Arc::get_mut(&mut controller).unwrap().vault_backend = Arc::new(FakeVault);
    controller
        .runtime
        .proxy_desired
        .store(true, Ordering::Release);
    let mut bind = true;
    assert!(proxy_health(&controller, &mut bind).await == Health::Terminal);
    assert!(!bind);
    assert!(proxy_health(&controller, &mut bind).await == Health::Terminal);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), foreign.accept())
            .await
            .is_err()
    );
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

struct FakeVault;
impl crate::app_state::ProxyKeyVaultBackend for FakeVault {
    fn load_or_init(&self, _: &Store) -> Result<crate::platform::vault::ProxyKeyLoaded, ErrorPayload> {
        Ok(crate::platform::vault::ProxyKeyLoaded {
            secret: "synthetic-key".into(),
            key_prefix: "synthetic".into(),
            key_last4: "-key".into(),
        })
    }
    fn read(&self, _: &Store) -> Result<String, ErrorPayload> {
        Ok("synthetic-key".into())
    }
    fn rotate(&self, _: &Store) -> Result<crate::platform::vault::RotatedProxyKey, ErrorPayload> {
        unreachable!()
    }
    fn restore(&self, _: &Store, _: Option<&[u8]>) -> Result<(), ErrorPayload> {
        unreachable!()
    }
}

async fn with_quota(app: Router) -> (Arc<AppController>, std::path::PathBuf, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let (mut controller, dir) = fixture(port);
    let controller_mut = Arc::get_mut(&mut controller).unwrap();
    controller_mut
        .store
        .update_state(|state| {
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
            Ok(())
        })
        .unwrap();
    let profile = controller_mut
        .store
        .account_dir(&ToolId::Codex, "cdx_fake")
        .unwrap();
    std::fs::create_dir_all(&profile).unwrap();
    let jwt = format!(
        "e30.{}.synthetic",
        URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"exp":Utc::now().timestamp()+3600})).unwrap())
    );
    std::fs::write(
        profile.join("auth.json"),
        serde_json::to_vec(&json!({"tokens":{"access_token":jwt}})).unwrap(),
    )
    .unwrap();
    let runtime = Arc::get_mut(&mut controller_mut.runtime).unwrap();
    runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/usage");
    runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
    runtime.endpoints.codex_npm_latest_url = format!("http://127.0.0.1:{port}/missing");
    (controller, dir, server)
}

fn good_quota() -> serde_json::Value {
    json!({"rate_limit": {"primary_window":{"used_percent":20,"limit_window_seconds":18000},
        "secondary_window":{"used_percent":10,"limit_window_seconds":604800}}})
}

#[tokio::test]
async fn recovery_restores_from_fresh_quota_without_starting_a_stopped_proxy() {
    let app = Router::new().route("/usage", get(|| async { Json(good_quota()) }));
    let (controller, dir, server) = with_quota(app).await;
    episode(controller.clone(), Instant::now()).await;
    assert_eq!(
        *controller.ops.recovery.lock().unwrap(),
        RecoveryState::Restored
    );
    assert!(controller.proxy_handle.read().await.is_none());
    assert!(controller.ops.alerts.lock().unwrap().is_empty());
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn auth_and_rate_limit_stop_without_retry() {
    for status in [
        axum::http::StatusCode::UNAUTHORIZED,
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        axum::http::StatusCode::BAD_REQUEST,
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let app = Router::new().route(
            "/usage",
            get(move || {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::AcqRel);
                    (status, [("retry-after", "300")], "synthetic")
                }
            }),
        );
        let (controller, dir, server) = with_quota(app).await;
        controller
            .store
            .update_state(|s| {
                s.settings.auto_refresh_codex_oauth = false;
                Ok(())
            })
            .unwrap();
        episode(controller.clone(), Instant::now()).await;
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(
            *controller.ops.recovery.lock().unwrap(),
            RecoveryState::Degraded
        );
        assert_eq!(controller.ops.alerts.lock().unwrap().len(), 1);
        if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
            episode(controller.clone(), Instant::now()).await;
            assert_eq!(calls.load(Ordering::Acquire), 1);
        }
        server.abort();
        let _ = server.await;
        drop(controller);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn transient_errors_have_three_attempts_with_five_and_twenty_second_waits() {
    let times = Arc::new(Mutex::new(Vec::new()));
    let recorded = times.clone();
    let app = Router::new().route(
        "/usage",
        get(move || {
            let times = recorded.clone();
            async move {
                times.lock().unwrap().push(Instant::now());
                (axum::http::StatusCode::SERVICE_UNAVAILABLE, "synthetic")
            }
        }),
    );
    let (controller, dir, server) = with_quota(app).await;
    episode(controller.clone(), Instant::now()).await;
    let times = times.lock().unwrap().clone();
    assert_eq!(times.len(), 3);
    assert!(times[1].duration_since(times[0]) >= Duration::from_secs(5));
    assert!(times[2].duration_since(times[1]) >= Duration::from_secs(20));
    assert_eq!(
        *controller.ops.recovery.lock().unwrap(),
        RecoveryState::Degraded
    );
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn quota_wait_timeout_keeps_the_original_read_and_joins_it() {
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (count, arrived, gate) = (calls.clone(), entered.clone(), release.clone());
    let app = Router::new().route(
        "/usage",
        get(move || {
            let (count, arrived, gate) = (count.clone(), arrived.clone(), gate.clone());
            async move {
                count.fetch_add(1, Ordering::AcqRel);
                arrived.notify_one();
                gate.notified().await;
                Json(good_quota())
            }
        }),
    );
    let (controller, dir, server) = with_quota(app).await;
    let since = Instant::now();
    // Wait deterministically until the spawned read enters `/usage`, then cancel the caller wait
    // so both subsequent 100ms timeout checks join the same in-flight read without starting a second one.
    tokio::select! {
        _ = quota_report(&controller, since, None) => panic!("quota read should stay blocked until gate release"),
        _ = tokio::time::timeout(Duration::from_secs(5), entered.notified()) => {}
    }
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(controller.runtime.quota_reads.snapshot().0);
    for _ in 0..2 {
        assert!(tokio::time::timeout(
            Duration::from_millis(100),
            quota_report(&controller, since, None)
        )
        .await
        .is_err());
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert!(controller.runtime.quota_reads.snapshot().0);
    }
    release.notify_one();
    let report = quota_report(&controller, since, None).await.unwrap();
    assert!(report.successful.contains("cdx_fake"));
    assert_eq!(calls.load(Ordering::Acquire), 1);
    controller.recovery.stop_quota().await;
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn latest_stop_wins_while_recovery_is_waiting_for_the_vault() {
    struct GateVault {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }
    impl crate::app_state::ProxyKeyVaultBackend for GateVault {
        fn load_or_init(
            &self,
            store: &Store,
        ) -> Result<crate::platform::vault::ProxyKeyLoaded, ErrorPayload> {
            self.entered.notify_one();
            let (lock, wake) = &*self.release;
            let guard = lock.lock().unwrap();
            let _guard = wake
                .wait_timeout_while(guard, Duration::from_secs(5), |released| !*released)
                .unwrap();
            FakeVault.load_or_init(store)
        }
        fn read(&self, store: &Store) -> Result<String, ErrorPayload> {
            FakeVault.read(store)
        }
        fn rotate(&self, store: &Store) -> Result<crate::platform::vault::RotatedProxyKey, ErrorPayload> {
            FakeVault.rotate(store)
        }
        fn restore(&self, store: &Store, bytes: Option<&[u8]>) -> Result<(), ErrorPayload> {
            FakeVault.restore(store, bytes)
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (mut controller, dir) = fixture(port);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    Arc::get_mut(&mut controller).unwrap().vault_backend = Arc::new(GateVault {
        entered: entered.clone(),
        release: release.clone(),
    });
    controller
        .runtime
        .proxy_desired
        .store(true, Ordering::Release);
    let job = controller.clone();
    let recovering = tokio::spawn(async move {
        job.recover_proxy_listener().await.unwrap();
    });
    entered.notified().await;
    let job = controller.clone();
    let stopping = tokio::spawn(async move {
        job.stop_codex_proxy().await.unwrap();
    });
    while controller.runtime.proxy_desired.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    *release.0.lock().unwrap() = true;
    release.1.notify_one();
    recovering.await.unwrap();
    stopping.await.unwrap();
    assert!(controller.proxy_handle.read().await.is_none());
    assert!(!controller.runtime.is_running());
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn recovery_joins_a_post_resume_manual_read_and_shutdown_cancels_its_worker() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let (signal, gate, count) = (entered.clone(), release.clone(), calls.clone());
    let app = Router::new().route(
        "/usage",
        get(move || {
            let (signal, gate, count) = (signal.clone(), gate.clone(), count.clone());
            async move {
                count.fetch_add(1, Ordering::AcqRel);
                signal.notify_one();
                gate.notified().await;
                Json(good_quota())
            }
        }),
    );
    let (controller, dir, server) = with_quota(app).await;
    let since = Instant::now();
    let job = controller.clone();
    let manual = tokio::spawn(async move {
        crate::quota::run_quota_tick(
            &job.store,
            &job.runtime,
            &job.locks,
            job.sink.as_ref(),
            &job.agy_backend,
            WorkerQuotaTickPayload {
                tool_id: Some(ToolId::Codex),
                account_id: None,
                trigger: QuotaTrigger::Manual,
                force: false,
                discover_models: false,
            },
        )
        .await
        .unwrap();
    });
    entered.notified().await;
    let job = controller.clone();
    let waiting = tokio::spawn(async move { quota_report(&job, since, None).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(calls.load(Ordering::Acquire), 1);
    release.notify_one();
    manual.await.unwrap();
    assert!(waiting.await.unwrap().successful.contains("cdx_fake"));
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let worker = tokio::spawn(run(controller.clone()));
    controller.runtime.signal_shutdown();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_start_during_quota_wait_rechecks_the_new_listener_intent() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (signal, gate) = (entered.clone(), release.clone());
    let app = Router::new().route(
        "/usage",
        get(move || {
            let (signal, gate) = (signal.clone(), gate.clone());
            async move {
                signal.notify_one();
                gate.notified().await;
                Json(good_quota())
            }
        }),
    );
    let (mut controller, dir, server) = with_quota(app).await;
    Arc::get_mut(&mut controller).unwrap().vault_backend = Arc::new(FakeVault);
    let job = controller.clone();
    let recovering = tokio::spawn(async move { episode(job, Instant::now()).await });
    entered.notified().await;
    // The synthetic upstream holds this same test port, so the new Start must fail closed.
    assert!(controller.start_codex_proxy().await.is_err());
    release.notify_one();
    recovering.await.unwrap();
    assert_eq!(
        *controller.ops.recovery.lock().unwrap(),
        RecoveryState::Degraded
    );
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn shutdown_during_recovery_aborts_the_quota_wait_without_new_reads() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let app = Router::new().route(
        "/usage",
        get(move || {
            let signal = signal.clone();
            async move {
                signal.notify_one();
                std::future::pending::<()>().await;
                Json(good_quota())
            }
        }),
    );
    let (controller, dir, server) = with_quota(app).await;
    let since = Instant::now() - Duration::from_secs(10);
    controller.recovery.observe(sample(0, 0, true), since);
    controller
        .recovery
        .observe(sample(120_000, 1000, true), since);
    let worker = tokio::spawn(run_with_samples(controller.clone(), || {
        sample(120_000, 1000, true)
    }));
    entered.notified().await;
    assert!(controller.runtime.quota_reads.snapshot().0);
    controller.runtime.signal_shutdown();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    assert!(!controller.runtime.quota_reads.snapshot().0);
    assert!(controller.recovery.quota.lock().await.is_none());
    server.abort();
    let _ = server.await;
    drop(controller);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn another_interruption_during_an_active_read_cannot_restore_from_that_read() {
    for offline in [false, true] {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (signal, gate) = (entered.clone(), release.clone());
        let app = Router::new()
            .route("/usage", get(|| async { Json(good_quota()) }))
            .route(
                "/missing",
                get(move || {
                    let (signal, gate) = (signal.clone(), gate.clone());
                    async move {
                        signal.notify_one();
                        gate.notified().await;
                        Json(json!({"available_count":1}))
                    }
                }),
            );
        let (controller, dir, server) = with_quota(app).await;
        let since = Instant::now() - COALESCE;
        controller.recovery.observe(sample(0, 0, true), since);
        controller
            .recovery
            .observe(sample(120_000, 1000, true), since);
        assert!(controller.recovery.claim_episode(Instant::now()).is_some());
        let job = controller.clone();
        let recovering = tokio::spawn(async move { episode(job, since).await });
        entered.notified().await;
        if offline {
            controller
                .recovery
                .observe(sample(121_000, 2000, false), Instant::now());
            controller
                .recovery
                .observe(sample(122_000, 3000, true), Instant::now());
        } else {
            controller
                .recovery
                .observe(sample(240_000, 2000, true), Instant::now());
        }
        release.notify_one();
        recovering.await.unwrap();
        assert_eq!(
            *controller.ops.recovery.lock().unwrap(),
            RecoveryState::Degraded
        );
        assert_eq!(controller.ops.alerts.lock().unwrap().len(), 1);
        assert!(controller
            .recovery
            .signals
            .lock()
            .unwrap()
            .pending
            .is_none());
        assert_eq!(
            controller
                .store
                .load_state_resilient()
                .unwrap()
                .state
                .codex_accounts[0]
                .quota
                .as_ref()
                .unwrap()
                .five_hour
                .remaining_pct,
            Some(80.0)
        );
        server.abort();
        let _ = server.await;
        drop(controller);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
