use super::*;
use crate::models::ops::{Counter, UsageQuery};
use crate::ops_store::OpsStore;
use crate::telemetry::Telemetry;
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn proxy_ops_tracks_real_attempts_stream_eof_cancel_and_preserves_legacy_usage() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let upstream=Router::new().route("/responses",post(move |headers:HeaderMap,Json(body):Json<Value>| {
        let calls=counted.clone();async move {
            calls.fetch_add(1,Ordering::AcqRel);
            let auth=headers.get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).unwrap_or("");
            match body["input"].as_str().unwrap_or("") {
                "retry" if auth.contains("ops_fake_a")=>(StatusCode::TOO_MANY_REQUESTS,Json(json!({"usage":{"input_tokens":10,"cached_input_tokens":2,"output_tokens":1}}))).into_response(),
                "plain"=>(StatusCode::OK,Json(json!({"id":"plain","output":[],"usage":{"input_tokens":20,"output_tokens":2}}))).into_response(),
                "broken"=>(StatusCode::OK,[(header::CONTENT_TYPE,"text/event-stream")],"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ops-sensitive-output-marker\"}\n\ndata: {\"usage\":{\"input_tokens\":900,\"cached_input_tokens\":800}}\n\n").into_response(),
                "cancel"=> {
                    let first=futures_util::stream::once(async {Ok::<Bytes,std::io::Error>(Bytes::from_static(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ops-sensitive-output-marker\"}\n\ndata: {\"usage\":{\"input_tokens\":500,\"cached_input_tokens\":400}}\n\n"))});
                    (StatusCode::OK,[(header::CONTENT_TYPE,"text/event-stream")],Body::from_stream(first.chain(futures_util::stream::pending()))).into_response()
                }
                _=>(StatusCode::OK,[(header::CONTENT_TYPE,"text/event-stream")],"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ops-sensitive-output-marker\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"ok\",\"output\":[],\"usage\":{\"input_tokens\":100,\"cached_input_tokens\":50,\"output_tokens\":5}}}\n\ndata: [DONE]\n\n").into_response(),
            }
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, upstream).await;
    });
    let endpoints = crate::runtime::EndpointConfig {
        codex_responses_url: format!("http://127.0.0.1:{port}/responses"),
        ..Default::default()
    };
    let secret = "aisw_OpsSyntheticTestKey123456789";
    let (dir, store, runtime, _, port, mut handle) = spawn_proxy_with_endpoints(
        "ops-collector",
        vec![
            make_slot("cdx_a", "Fake A", 1, 90.0),
            make_slot("cdx_b", "Fake B", 2, 90.0),
        ],
        secret,
        endpoints,
    )
    .await;
    for (id, token) in [("cdx_a", "ops_fake_a"), ("cdx_b", "ops_fake_b")] {
        write_auth(
            &store.account_dir(&ToolId::Codex, id).unwrap(),
            token,
            "synthetic-refresh",
            "2026-12-16T00:00:00Z",
        );
    }
    *runtime.model_registry.lock().unwrap() = vec!["gpt-5.4".into()];
    let db = Arc::new(OpsStore::open(&store).unwrap());
    let (producer, worker) = Telemetry::channel(db.clone());
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let writer = tokio::spawn(worker.run(
        Arc::new(|| HashSet::from(["gpt-5.4".into()])),
        Arc::new(|| {}),
    ));
    let at = Utc::now();
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/v1/responses");
    let invalid = client
        .post(&url)
        .bearer_auth(secret)
        .json(&json!({"model":" "}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let denied = client
        .post(&url)
        .bearer_auth("wrong")
        .json(&json!({"model":"gpt-5.4"}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let health = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    for (input, stream) in [("retry", false), ("plain", false), ("broken", true)] {
        let response=client.post(&url).bearer_auth(secret).json(&json!({"model":"gpt-5.4","input":input,"stream":stream,"instructions":"ops-sensitive-prompt-marker","metadata":{"session_id":"ops-sensitive-session-marker"}})).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.bytes().await.unwrap();
        if input == "broken" {
            assert!(bytes.starts_with(b"data:"));
        } else {
            assert!(serde_json::from_slice::<Value>(&bytes).is_ok());
        }
    }
    let cancel = client
        .post(&url)
        .bearer_auth(secret)
        .json(&json!({"model":"gpt-5.4","input":"cancel","stream":true}))
        .send()
        .await
        .unwrap();
    let mut stream = cancel.bytes_stream();
    assert!(stream.next().await.unwrap().is_ok());
    drop(stream);
    handle.stop().await;
    assert!(producer.shutdown().await);
    writer.await.unwrap();
    runtime
        .wait_pending_usage_writes(Duration::from_secs(2))
        .await;
    let view = crate::usage::get_usage(
        &db,
        &UsageQuery {
            from: at - chrono::Duration::hours(1),
            to: at + chrono::Duration::hours(1),
            account_id: None,
            model: None,
            offset: None,
        },
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::Acquire), 5);
    assert_eq!(view.summary.requests, Counter(4));
    assert_eq!(view.summary.attempts, Counter(5));
    assert_eq!(view.summary.failovers, Counter(1));
    assert_eq!(view.summary.successes, Counter(2));
    assert_eq!(view.summary.errors, Counter(1));
    assert_eq!(view.summary.cancelled, Counter(1));
    assert_eq!(view.summary.input, Some(Counter(130)));
    assert_eq!(view.summary.cached, Some(Counter(52)));
    assert_eq!(view.summary.output, Some(Counter(8)));
    let legacy = store.load_api_usage_resilient().unwrap();
    assert_eq!(legacy.total_requests, 4);
    assert_eq!(legacy.total.input_tokens, 1520);
    for suffix in ["", "-wal"] {
        if let Ok(bytes) = std::fs::read(
            store
                .ops_db_path()
                .with_file_name(format!("ops.db{suffix}")),
        ) {
            let text = String::from_utf8_lossy(&bytes);
            for marker in [
                "ops-sensitive-output-marker",
                "ops-sensitive-prompt-marker",
                "ops-sensitive-session-marker",
            ] {
                assert!(!text.contains(marker));
            }
        }
    }
    server.abort();
    drop(producer);
    drop(runtime);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn proxy_session_switch_requires_actual_requests_after_idle_serving_change() {
    use crate::models::ops::*;
    let app=Router::new().route("/responses",post(|headers:HeaderMap|async move {
        let a=headers.get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).unwrap_or("").contains("ops_fake_a");
        Json(json!({"id":"synthetic","output":[],"usage":{"input_tokens":if a {10_000} else {11_000},"cached_input_tokens":if a {8_000} else {2_000},"output_tokens":1}}))
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let endpoint = crate::runtime::EndpointConfig {
        codex_responses_url: format!("http://127.0.0.1:{mock_port}/responses"),
        ..Default::default()
    };
    let secret = "aisw_OpsSyntheticSessionTestKey123";
    let (dir, store, runtime, sink, port, mut handle) = spawn_proxy_with_endpoints(
        "ops-session",
        vec![
            make_slot("cdx_a", "Private name", 1, 90.0),
            make_slot("cdx_b", "Private name", 2, 90.0),
        ],
        secret,
        endpoint,
    )
    .await;
    for (id, token) in [("cdx_a", "ops_fake_a"), ("cdx_b", "ops_fake_b")] {
        write_auth(
            &store.account_dir(&ToolId::Codex, id).unwrap(),
            token,
            "synthetic-refresh",
            "2026-12-16T00:00:00Z",
        );
    }
    *runtime.model_registry.lock().unwrap() = vec!["gpt-5.4".into()];
    let db = Arc::new(OpsStore::open(&store).unwrap());
    let (producer, writer) = Telemetry::channel(db.clone());
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let writing = tokio::spawn(writer.run(
        Arc::new(|| HashSet::from(["gpt-5.4".into()])),
        Arc::new(|| {}),
    ));
    let at = Utc::now();
    let query = UsageQuery {
        from: at - chrono::Duration::hours(1),
        to: at + chrono::Duration::hours(1),
        account_id: None,
        model: None,
        offset: None,
    };
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/v1/responses");
    let first = client
        .post(&url)
        .bearer_auth(secret)
        .header("session_id", "ops-private-session")
        .json(&json!({"model":"gpt-5.4","input":"synthetic","stream":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let _: Value = first.json().await.unwrap();
    let job = producer.begin().unwrap();
    let updated = store
        .update_state(|state| {
            state.codex_accounts[0].order = 2;
            state.codex_accounts[1].order = 1;
            Ok(state.clone())
        })
        .unwrap();
    crate::runtime::sync_serving_account(
        &updated,
        &runtime,
        sink.as_ref(),
        FailoverReason::QueueReordered,
        None,
        true,
        Some(&job),
    );
    drop(job);
    let second = client
        .post(&url)
        .bearer_auth(secret)
        .header("session_id", "ops-private-session")
        .json(&json!({"model":"gpt-5.4","input":"synthetic","stream":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    let _: Value = second.json().await.unwrap();
    handle.stop().await;
    assert!(producer.shutdown().await);
    writing.await.unwrap();
    let view = crate::usage::get_usage(&db, &query).unwrap();
    assert_eq!(view.summary.requests, Counter(2));
    let sessions: Vec<_> = view
        .switches
        .iter()
        .filter(|event| event.kind == SwitchKind::Session)
        .collect();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].reason, SwitchReason::Observed);
    let detail = crate::usage::get_switch_detail(
        &db,
        &SwitchQuery {
            switch_id: sessions[0].id.clone(),
        },
    )
    .unwrap();
    assert_eq!(detail.delta_uncached, Some(SignedCounter(7_000)));
    let serving: Vec<_> = view
        .switches
        .iter()
        .filter(|event| event.kind == SwitchKind::Serving)
        .collect();
    assert_eq!(serving.len(), 1);
    assert_eq!(serving[0].reason, SwitchReason::QueueReordered);
    server.abort();
    drop(producer);
    drop(runtime);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}
