use super::*;
use crate::ops_store::OpsStore;
use crate::telemetry::Telemetry;
use std::collections::HashSet;

#[tokio::test]
async fn older_quota_read_cannot_replace_a_newer_committed_read() {
    for older_failure in [false, true] {
        let dir = std::env::temp_dir().join(format!("aisw-quota-order-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (signal, gate) = (arrived.clone(), release.clone());
        let app = Router::new().route("/usage", get(move || {
        let (signal, gate, calls) = (signal.clone(), gate.clone(), calls.clone());
        async move {
            let older = calls.fetch_add(1, Ordering::AcqRel) == 0;
            if older { signal.notify_one(); gate.notified().await; }
            if older && older_failure { return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "synthetic").into_response(); }
            Json(json!({"rate_limit": {
                "primary_window": {"used_percent": if older {80} else {20}, "limit_window_seconds":18000},
                "secondary_window": {"used_percent":10, "limit_window_seconds":604800}
            }})).into_response()
        }
    }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut state = StoredState::default();
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_order".into(),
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
        let profile = store.account_dir(&ToolId::Codex, "cdx_order").unwrap();
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(
            profile.join("auth.json"),
            serde_json::to_vec(&json!({"tokens":{
                "access_token":make_jwt(Utc::now().timestamp()+3600), "refresh_token":"synthetic"
            }}))
            .unwrap(),
        )
        .unwrap();
        let mut runtime = ProxyRuntimeState::from_stored(&state, String::new());
        runtime.endpoints.wham_usage_url = format!("http://127.0.0.1:{port}/usage");
        runtime.endpoints.wham_reset_credits_url = format!("http://127.0.0.1:{port}/missing");
        runtime.endpoints.codex_npm_latest_url = format!("http://127.0.0.1:{port}/missing");
        let runtime = Arc::new(runtime);
        let locks = Arc::new(AppLocks::default());
        let run = |store: Store, runtime: Arc<ProxyRuntimeState>, locks: Arc<AppLocks>| async move {
            let backend: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
                status_email: StdMutex::new(None),
                cred: StdMutex::new(None),
                usage_payload: StdMutex::new(Err(ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    "unused",
                ))),
            });
            run_quota_tick(
                &store,
                &runtime,
                &locks,
                &TestSink::default(),
                &backend,
                WorkerQuotaTickPayload {
                    tool_id: Some(ToolId::Codex),
                    account_id: Some("cdx_order".into()),
                    trigger: QuotaTrigger::AccountAdded,
                    force: false,
                    discover_models: false,
                },
            )
            .await
            .unwrap();
        };
        let older = tokio::spawn(run(store.clone(), runtime.clone(), locks.clone()));
        arrived.notified().await;
        run(store.clone(), runtime.clone(), locks.clone()).await;
        release.notify_one();
        older.await.unwrap();
        let current = store.load_state_resilient().unwrap().state;
        assert_eq!(
            current.codex_accounts[0]
                .quota
                .as_ref()
                .unwrap()
                .five_hour
                .remaining_pct,
            Some(80.0)
        );
        server.abort();
        let _ = server.await;
        drop(runtime);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn quota_ops_projects_only_committed_success_and_keeps_job_epoch() {
    for case in ["success", "failure", "clear", "removed"] {
        let dir = std::env::temp_dir().join(format!("aisw-quota-ops-{}", Uuid::new_v4()));
        let store = Store::for_test(dir.clone()).unwrap();
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (signal, gate) = (arrived.clone(), release.clone());
        let app=Router::new().route("/usage",get(move || {
            let (signal,gate)=(signal.clone(),gate.clone());async move {
                signal.notify_one();if matches!(case,"clear"|"removed") {gate.notified().await;}
                if case=="failure" {return (axum::http::StatusCode::INTERNAL_SERVER_ERROR,"synthetic provider error").into_response();}
                Json(json!({"plan_type":"plus","email":"ops-private-quota@example.com","rate_limit":{"primary_window":{"used_percent":20.0,"limit_window_seconds":18000,"reset_at":1893456000},"secondary_window":{"used_percent":85.0,"limit_window_seconds":604800,"reset_at":1893974400}}})).into_response()
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut state = StoredState::default();
        state.codex_accounts.push(StoredCodexAccount {
            id: "cdx_ops".into(),
            name: "ops-private-name-marker".into(),
            email: None,
            plan: None,
            is_default: false,
            order: 1,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: Some(WeeklyLock {
                enabled: true,
                remaining_threshold: 20,
                locked: false,
            }),
            quota: None,
            last_used_at: None,
        });
        store.save_state(&state).unwrap();
        let profile = store.account_dir(&ToolId::Codex, "cdx_ops").unwrap();
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("auth.json"),serde_json::to_vec(&json!({"tokens":{"access_token":make_jwt(Utc::now().timestamp()+3600),"refresh_token":"synthetic"}})).unwrap()).unwrap();
        let mut runtime = ProxyRuntimeState::from_stored(&state, String::new());
        let base = format!("http://127.0.0.1:{port}");
        runtime.endpoints.wham_usage_url = format!("{base}/usage");
        runtime.endpoints.wham_reset_credits_url = format!("{base}/missing");
        runtime.endpoints.codex_npm_latest_url = format!("{base}/missing");
        runtime.set_status(crate::models::ProxyServerState::Running, None);
        runtime.set_serving_id(Some("cdx_ops".into()));
        let runtime = Arc::new(runtime);
        let db = Arc::new(OpsStore::open(&store).unwrap());
        let (producer, writer) = Telemetry::channel(db.clone());
        assert!(runtime.telemetry.set(producer.clone()).is_ok());
        let writing = tokio::spawn(writer.run(Arc::new(HashSet::new), Arc::new(|| {})));
        let (task_store, task_runtime) = (store.clone(), runtime.clone());
        let task = tokio::spawn(async move {
            let locks = Arc::new(AppLocks::default());
            let sink = TestSink::default();
            let backend: Arc<dyn AgyCliBackend> = Arc::new(MockAgy {
                status_email: StdMutex::new(None),
                usage_payload: StdMutex::new(Err(ErrorPayload::new(
                    ErrorCode::ErrUpstream,
                    "unused",
                ))),
                cred: StdMutex::new(None),
            });
            run_quota_tick(
                &task_store,
                &task_runtime,
                &locks,
                &sink,
                &backend,
                WorkerQuotaTickPayload {
                    tool_id: Some(ToolId::Codex),
                    account_id: None,
                    trigger: QuotaTrigger::Manual,
                    force: true,
                    discover_models: false,
                },
            )
            .await
        });
        arrived.notified().await;
        if case == "clear" {
            db.clear_telemetry(Utc::now()).unwrap();
            producer.on_clear(1);
        }
        if case == "removed" {
            store
                .update_state(|state| {
                    state.codex_accounts.clear();
                    Ok(())
                })
                .unwrap();
        }
        release.notify_one();
        task.await.unwrap().unwrap();
        assert!(producer.shutdown().await);
        writing.await.unwrap();
        let rows: i64 = db
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM quota_samples", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, i64::from(case == "success"), "{case}");
        let requests: i64 = db
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM requests", [], |r| r.get(0))
            .unwrap();
        assert_eq!(requests, 0);
        if case == "clear" {
            assert_eq!(
                db.connection()
                    .unwrap()
                    .query_row("SELECT count(*) FROM switches", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                0
            );
            assert_eq!(
                store.load_state_resilient().unwrap().state.codex_accounts[0]
                    .quota
                    .as_ref()
                    .unwrap()
                    .five_hour
                    .remaining_pct,
                Some(80.0)
            );
        }
        if case == "removed" {
            assert!(store
                .load_state_resilient()
                .unwrap()
                .state
                .codex_accounts
                .is_empty());
        }
        assert!(store.ops_db_path().is_file());
        for suffix in ["", "-wal"] {
            if let Ok(bytes) = std::fs::read(
                store
                    .ops_db_path()
                    .with_file_name(format!("ops.db{suffix}")),
            ) {
                let raw = String::from_utf8_lossy(&bytes);
                assert!(!raw.contains("ops-private-quota@example.com"));
                assert!(!raw.contains("ops-private-name-marker"));
            }
        }
        if case == "success" {
            let persisted = store.load_state_resilient().unwrap().state;
            assert_eq!(
                persisted.codex_accounts[0].email.as_deref(),
                Some("ops-private-quota@example.com")
            );
        }
        server.abort();
        drop(runtime);
        drop(producer);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
}
