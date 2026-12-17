use super::*;
use crate::models::ops::*;
use crate::ops_store::OpsStore;
use crate::store::{Store, StoredState};
use crate::telemetry::Telemetry;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

struct TempStore(Store);
impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.root());
    }
}

#[test]
fn proxy_optional_usage_preserves_unknown_zero_and_field_precedence() {
    assert_eq!(OptionalUsage::parse(&json!({})), OptionalUsage::default());
    assert_eq!(
        OptionalUsage::parse(
            &json!({"input_tokens":0,"prompt_tokens":99,"output_tokens":0,"cached_input_tokens":0})
        ),
        OptionalUsage {
            input: Some(0),
            cached: Some(0),
            output: Some(0)
        }
    );
    let invalid = OptionalUsage::parse(
        &json!({"input_tokens":-1,"prompt_tokens":42,"output_tokens":1.0,"cached_input_tokens":"0"}),
    );
    assert_eq!(invalid, OptionalUsage::default());
    let bad_pair = OptionalUsage::parse(
        &json!({"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":11}}),
    );
    assert_eq!(
        bad_pair,
        OptionalUsage {
            input: Some(10),
            cached: None,
            output: Some(2)
        }
    );
    let priority = OptionalUsage::parse(
        &json!({"input_tokens":100,"input_tokens_details":{"cached_tokens":20},"cached_input_tokens":90,"prompt_tokens_details":{"cached_tokens":99}}),
    );
    assert_eq!(priority.cached, Some(20));
    let overflow: serde_json::Value =
        serde_json::from_str("{\"input_tokens\":18446744073709551616}").unwrap();
    assert_eq!(OptionalUsage::parse(&overflow).input, None);
}

#[tokio::test]
async fn proxy_trace_final_snapshot_is_not_max_or_sum_and_contains_no_content() {
    let store = TempStore(
        Store::for_test(std::env::temp_dir().join(format!("aisw-proxy-trace-{}", Uuid::new_v4())))
            .unwrap(),
    );
    let db = Arc::new(OpsStore::open(&store.0).unwrap());
    let (producer, worker) = Telemetry::channel(db.clone());
    let runtime =
        crate::runtime::ProxyRuntimeState::from_stored(&StoredState::default(), String::new());
    *runtime.model_registry.lock().unwrap() = vec!["gpt-5.4".into()];
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let at = Utc::now();
    let trace = TraceAdmission::begin(&runtime)
        .unwrap()
        .accept(&runtime, "gpt-5.4");
    let mut observer = AttemptObserver::new(Some(&trace), "cdx_a");
    observer.http_status(200);
    let body=b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"sensitive-output-marker\"}\n\ndata: {\"usage\":{\"input_tokens\":100,\"cached_input_tokens\":90}}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":10,\"cached_input_tokens\":2,\"output_tokens\":1}}}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":10,\"cached_input_tokens\":2,\"output_tokens\":1}}}\n\n";
    for chunk in body.chunks(3) {
        observer.chunk(chunk);
    }
    observer.eof();
    drop(observer);
    drop(trace);
    let task = tokio::spawn(worker.run(
        Arc::new(|| std::collections::HashSet::from(["gpt-5.4".into()])),
        Arc::new(|| {}),
    ));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    let view = crate::usage::get_usage(
        &db,
        &UsageQuery {
            from: at - ChronoDuration::hours(1),
            to: at + ChronoDuration::hours(1),
            account_id: None,
            model: None,
            offset: None,
        },
    )
    .unwrap();
    assert_eq!(view.summary.requests, Counter(1));
    assert_eq!(view.summary.attempts, Counter(1));
    assert_eq!(view.summary.successes, Counter(1));
    assert_eq!(view.summary.input, Some(Counter(10)));
    assert_eq!(view.summary.cached, Some(Counter(2)));
    assert_eq!(view.summary.coverage.ttft_n, Counter(1));
    for suffix in ["", "-wal"] {
        let file = store
            .0
            .ops_db_path()
            .with_file_name(format!("ops.db{suffix}"));
        if let Ok(bytes) = std::fs::read(file) {
            assert!(!String::from_utf8_lossy(&bytes).contains("sensitive-output-marker"));
        }
    }
}

async fn view_for(run: impl FnOnce(&crate::runtime::ProxyRuntimeState)) -> UsageView {
    let store = TempStore(
        Store::for_test(std::env::temp_dir().join(format!("aisw-proxy-trace-{}", Uuid::new_v4())))
            .unwrap(),
    );
    let db = Arc::new(OpsStore::open(&store.0).unwrap());
    let (producer, worker) = Telemetry::channel(db.clone());
    let runtime =
        crate::runtime::ProxyRuntimeState::from_stored(&StoredState::default(), String::new());
    *runtime.model_registry.lock().unwrap() = vec!["gpt-5.4".into()];
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let at = Utc::now();
    run(&runtime);
    let task = tokio::spawn(worker.run(
        Arc::new(|| std::collections::HashSet::from(["gpt-5.4".into()])),
        Arc::new(|| {}),
    ));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    crate::usage::get_usage(
        &db,
        &UsageQuery {
            from: at - ChronoDuration::hours(1),
            to: at + ChronoDuration::hours(1),
            account_id: None,
            model: None,
            offset: None,
        },
    )
    .unwrap()
}

async fn stats_for(run: impl FnOnce(&crate::runtime::ProxyRuntimeState)) -> Stats {
    view_for(run).await.summary
}

#[tokio::test]
async fn proxy_sessions_interleave_without_using_routing_cache_key_or_global_events_as_evidence() {
    let view=view_for(|runtime| {
        for (session,slot,input,cached,failover) in [("one","cdx_a",10_000,8_000,false),("two","cdx_b",20,0,false),("one","cdx_b",11_000,2_000,true),("two","cdx_a",30,0,false)] {
            let body=json!({"prompt_cache_key":"shared-routing-key","metadata":{"session_id":session}});
            let trace=TraceAdmission::begin(runtime).unwrap().accept_with_session(runtime,"gpt-5.4",&axum::http::HeaderMap::new(),&body);
            if failover {
                FailoverTelemetry::from_trace(Some(&trace)).publish(&crate::models::FailoverEvent {from_account_id:"cdx_a".into(),from_account_name:"ops-private-name".into(),to_account_id:Some("cdx_b".into()),to_account_name:Some("ops-private-name".into()),reason:crate::models::FailoverReason::Auth401,timestamp:Utc::now().to_rfc3339()});
            }
            let mut observer=AttemptObserver::new(Some(&trace),slot);observer.http_status(200);observer.json(&json!({"usage":{"input_tokens":input,"cached_input_tokens":cached,"output_tokens":1}}));observer.end_response();
        }
    }).await;
    assert_eq!(view.summary.requests, Counter(4));
    let session: Vec<_> = view
        .switches
        .iter()
        .filter(|event| event.kind == SwitchKind::Session)
        .collect();
    assert_eq!(session.len(), 2);
    assert!(session
        .iter()
        .any(|event| event.reason == SwitchReason::Auth401));
    assert!(session
        .iter()
        .any(|event| event.reason == SwitchReason::Observed));
    assert_eq!(
        view.switches
            .iter()
            .filter(|event| event.kind == SwitchKind::Serving)
            .count(),
        1
    );
}

#[tokio::test]
async fn proxy_session_late_body_overlap_cuts_both_requests_and_prior_chain() {
    let view = view_for(|runtime| {
        let body = json!({"metadata":{"session_id":"late-body-session"}});
        let headers = axum::http::HeaderMap::new();
        let emit = |slot: &str| {
            let trace = TraceAdmission::begin(runtime)
                .unwrap()
                .accept_with_session(runtime, "gpt-5.4", &headers, &body);
            let mut observer = AttemptObserver::new(Some(&trace), slot);
            observer.http_status(200);
            observer.json(&json!({"usage":{"input_tokens":10,"cached_input_tokens":5}}));
            observer.end_response();
        };
        emit("cdx_a");
        let first = TraceAdmission::begin(runtime)
            .unwrap()
            .accept_with_session(runtime, "gpt-5.4", &headers, &body);
        let pending = TraceAdmission::begin(runtime).unwrap();
        {
            let mut observer = AttemptObserver::new(Some(&first), "cdx_b");
            observer.http_status(200);
            observer.json(&json!({"usage":{"input_tokens":10,"cached_input_tokens":5}}));
            observer.end_response();
        }
        drop(first);
        let second = pending.accept_with_session(runtime, "gpt-5.4", &headers, &body);
        {
            let mut observer = AttemptObserver::new(Some(&second), "cdx_a");
            observer.http_status(200);
            observer.json(&json!({"usage":{"input_tokens":10,"cached_input_tokens":5}}));
            observer.end_response();
        }
        drop(second);
        emit("cdx_b");
        emit("cdx_a");
    })
    .await;
    assert_eq!(view.summary.requests, Counter(5));
    assert_eq!(
        view.switches
            .iter()
            .filter(|event| event.kind == SwitchKind::Session)
            .count(),
        1
    );
}

#[tokio::test]
async fn proxy_session_clear_discards_queued_pairs_and_starts_a_new_chain() {
    let store = TempStore(
        Store::for_test(
            std::env::temp_dir().join(format!("aisw-session-clear-{}", Uuid::new_v4())),
        )
        .unwrap(),
    );
    let db = Arc::new(OpsStore::open(&store.0).unwrap());
    let (producer, worker) = Telemetry::channel(db.clone());
    let runtime =
        crate::runtime::ProxyRuntimeState::from_stored(&StoredState::default(), String::new());
    *runtime.model_registry.lock().unwrap() = vec!["gpt-5.4".into()];
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let emit = |slot: &str| {
        let trace = TraceAdmission::begin(&runtime)
            .unwrap()
            .accept_with_session(
                &runtime,
                "gpt-5.4",
                &axum::http::HeaderMap::new(),
                &json!({"metadata":{"session_id":"private-clear-session"}}),
            );
        let mut observer = AttemptObserver::new(Some(&trace), slot);
        observer.http_status(200);
        observer.json(&json!({"usage":{"input_tokens":10,"cached_input_tokens":5}}));
        observer.end_response();
    };
    let at = Utc::now();
    emit("cdx_a");
    emit("cdx_b");
    db.clear_telemetry(at).unwrap();
    producer.on_clear(1);
    emit("cdx_a");
    emit("cdx_b");
    let task = tokio::spawn(worker.run(
        Arc::new(|| std::collections::HashSet::from(["gpt-5.4".into()])),
        Arc::new(|| {}),
    ));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    let view = crate::usage::get_usage(
        &db,
        &UsageQuery {
            from: at - ChronoDuration::hours(1),
            to: at + ChronoDuration::hours(1),
            account_id: None,
            model: None,
            offset: None,
        },
    )
    .unwrap();
    assert_eq!(view.summary.requests, Counter(2));
    assert_eq!(view.switches.len(), 1);
    assert_eq!(view.switches[0].kind, SwitchKind::Session);
    assert_eq!(view.storage, StorageState::Ok);
}

#[tokio::test]
async fn proxy_trace_early_eof_cancel_and_same_slot_retry_keep_correct_populations() {
    let stats=stats_for(|runtime| {
        {
            let trace=TraceAdmission::begin(runtime).unwrap().accept(runtime,"gpt-5.4");let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(200);
            observer.chunk(b"data: {\"usage\":{\"input_tokens\":900,\"cached_input_tokens\":800}}\n\n");observer.eof();
        }
        {
            let trace=TraceAdmission::begin(runtime).unwrap().accept(runtime,"gpt-5.4");let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(200);
            for chunk in "data: {\"type\":\"response.output_text.delta\",\"delta\":\"xin chào\"}\n\n".as_bytes().chunks(2) {observer.chunk(chunk);}
        }
        {
            let trace=TraceAdmission::begin(runtime).unwrap().accept(runtime,"gpt-5.4");
            {let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(401);}
            {let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(500);observer.json(&json!({"usage":{"input_tokens":10,"cached_input_tokens":2,"output_tokens":1}}));}
            {let mut observer=AttemptObserver::new(Some(&trace),"cdx_b");observer.http_status(200);observer.json(&json!({"usage":{"input_tokens":100,"cached_input_tokens":50,"output_tokens":5}}));observer.end_response();}
        }
    }).await;
    assert_eq!(stats.requests, Counter(3));
    assert_eq!(stats.attempts, Counter(5));
    assert_eq!(stats.errors, Counter(1));
    assert_eq!(stats.cancelled, Counter(1));
    assert_eq!(stats.successes, Counter(1));
    assert_eq!(stats.retries, Counter(1));
    assert_eq!(stats.failovers, Counter(1));
    assert_eq!(stats.input, Some(Counter(110)));
    assert_eq!(stats.cached, Some(Counter(52)));
    assert_eq!(stats.coverage.prompt_n, Counter(1));
    assert_eq!(stats.coverage.ttft_n, Counter(0));
}

#[tokio::test]
async fn proxy_trace_failed_json_does_not_become_success_or_fake_zero() {
    let stats = stats_for(|runtime| {
        let trace = TraceAdmission::begin(runtime)
            .unwrap()
            .accept(runtime, "gpt-5.4");
        let mut observer = AttemptObserver::new(Some(&trace), "cdx_a");
        observer.http_status(200);
        observer.json(
            &json!({"status":"failed","error":{"code":"synthetic"},"usage":{"output_tokens":2}}),
        );
        observer.end_response();
    })
    .await;
    assert_eq!(stats.errors, Counter(1));
    assert_eq!(stats.successes, Counter(0));
    assert_eq!(stats.input, None);
    assert_eq!(stats.output, Some(Counter(2)));
    assert_eq!(stats.hit_pct, None);
    assert_eq!(stats.coverage.duration_n, Counter(0));
}

#[tokio::test]
async fn proxy_trace_drop_after_provider_completion_is_still_client_cancellation() {
    let stats=stats_for(|runtime| {
        let trace=TraceAdmission::begin(runtime).unwrap().accept(runtime,"gpt-5.4");let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(200);
        observer.chunk(b"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":100,\"cached_input_tokens\":50}}}\n\n");
    }).await;
    assert_eq!(stats.cancelled, Counter(1));
    assert_eq!(stats.successes, Counter(0));
    assert_eq!(stats.input, Some(Counter(100)));
    assert_eq!(stats.cached, Some(Counter(50)));
    assert_eq!(stats.coverage.prompt_n, Counter(0));
    assert_eq!(stats.coverage.duration_n, Counter(0));
}

#[tokio::test]
async fn proxy_trace_sse_error_before_done_is_not_success() {
    let stats=stats_for(|runtime| {
        let trace=TraceAdmission::begin(runtime).unwrap().accept(runtime,"gpt-5.4");let mut observer=AttemptObserver::new(Some(&trace),"cdx_a");observer.http_status(200);
        observer.chunk(b"data: {\"error\":{\"code\":\"synthetic\"},\"usage\":{\"input_tokens\":10}}\n\ndata: [DONE]\n\n");observer.eof();
    }).await;
    assert_eq!(stats.errors, Counter(1));
    assert_eq!(stats.successes, Counter(0));
    assert_eq!(stats.input, Some(Counter(10)));
    assert_eq!(stats.coverage.prompt_n, Counter(0));
}

#[tokio::test]
async fn proxy_epoch_is_captured_before_awaiting_request_body() {
    use crate::proxy::{handle_codex_inference, ClientProtocol, ProxyRouterState};
    use axum::body::{Body, Bytes};
    let store = TempStore(
        Store::for_test(std::env::temp_dir().join(format!("aisw-upload-epoch-{}", Uuid::new_v4())))
            .unwrap(),
    );
    let db = Arc::new(OpsStore::open(&store.0).unwrap());
    let (producer, worker) = Telemetry::channel(db.clone());
    let runtime = Arc::new(crate::runtime::ProxyRuntimeState::from_stored(
        &StoredState::default(),
        "synthetic-key".into(),
    ));
    assert!(runtime.telemetry.set(producer.clone()).is_ok());
    let state = ProxyRouterState::new(
        store.0.clone(),
        runtime,
        Arc::new(crate::runtime::AppLocks::default()),
        Arc::new(crate::models::NoopEventSink),
    )
    .unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        "Bearer synthetic-key".parse().unwrap(),
    );
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let polled = Arc::new(tokio::sync::Notify::new());
    let signal = polled.clone();
    let stream = futures_util::stream::unfold(
        (receiver, Some(signal)),
        |(mut receiver, mut signal)| async move {
            let chunk = receiver.recv().await?;
            if let Some(signal) = signal.take() {
                signal.notify_one();
            }
            Some((chunk, (receiver, signal)))
        },
    );
    sender
        .send(Ok(Bytes::from_static(b"{\"model\":\"gpt-5.4\",")))
        .await
        .unwrap();
    let handler = tokio::spawn(handle_codex_inference(
        state,
        headers,
        Body::from_stream(stream),
        ClientProtocol::OpenAiResponses,
    ));
    polled.notified().await;
    db.clear_telemetry(Utc::now()).unwrap();
    producer.on_clear(1);
    sender
        .send(Ok(Bytes::from_static(b"\"input\":\"synthetic\"}")))
        .await
        .unwrap();
    drop(sender);
    assert_eq!(
        handler.await.unwrap().status(),
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    let task = tokio::spawn(worker.run(Arc::new(std::collections::HashSet::new), Arc::new(|| {})));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    assert_eq!(
        db.connection()
            .unwrap()
            .query_row("SELECT count(*) FROM requests", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}
