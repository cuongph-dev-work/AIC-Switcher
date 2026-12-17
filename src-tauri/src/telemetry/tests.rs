use super::*;
use crate::ops_store::{OpsStore, RequestFinal, RequestStatus, TelemetryRecord};
use crate::store::Store;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

struct TempStore(Store);
impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.root());
    }
}

fn fixture() -> (TempStore, Arc<OpsStore>, DateTime<Utc>) {
    let store = TempStore(
        Store::for_test(std::env::temp_dir().join(format!("aisw-telemetry-{}", Uuid::new_v4())))
            .unwrap(),
    );
    let db = Arc::new(OpsStore::open(&store.0).unwrap());
    (
        store,
        db,
        Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap(),
    )
}

fn record(at: DateTime<Utc>, epoch: u64) -> TelemetryRecord {
    TelemetryRecord::Request(RequestFinal {
        routing_reason: None,
        id: Uuid::new_v4().to_string(),
        epoch,
        started_at: at,
        ended_at: at,
        session_tag: None,
        model: "unknown".into(),
        status: RequestStatus::Error,
        final_slot: None,
        ttft_ms: None,
        duration_ms: 0,
        attempts: vec![],
    })
}

fn request_count(db: &OpsStore) -> i64 {
    db.connection()
        .unwrap()
        .query_row("SELECT count(*) FROM requests", [], |r| r.get(0))
        .unwrap()
}
fn partial(db: &OpsStore) -> bool {
    db.connection()
        .unwrap()
        .query_row("SELECT partial_since IS NOT NULL FROM meta", [], |r| {
            r.get(0)
        })
        .unwrap()
}
fn running(db: &OpsStore) -> bool {
    db.connection()
        .unwrap()
        .query_row("SELECT app_running FROM meta", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn telemetry_lifecycle_detects_unclean_exit_and_retains_only_recent_history() {
    let (_store, db, at) = fixture();
    db.commit_telemetry(
        &[record(at - ChronoDuration::days(31), 0), record(at, 0)],
        &HashSet::new(),
    )
    .unwrap();
    db.begin_telemetry_session(at).unwrap();
    assert!(running(&db));
    assert!(!partial(&db));
    assert_eq!(request_count(&db), 1);
    db.begin_telemetry_session(at + ChronoDuration::seconds(1))
        .unwrap();
    assert!(partial(&db));
    db.finish_telemetry_session().unwrap();
    assert!(!running(&db));
    db.clear_telemetry(at).unwrap();
    db.mark_telemetry_partial_for_epoch(0, at).unwrap();
    assert!(!partial(&db));
}

#[tokio::test]
async fn telemetry_full_queue_is_bounded_and_marks_loss_on_flush() {
    let (_store, db, at) = fixture();
    let (producer, worker) = Telemetry::with_capacity(db.clone(), 2);
    assert!(producer.submit(record(at, 0)));
    assert!(producer.submit(record(at, 0)));
    assert!(!producer.submit(record(at, 0)));
    assert_eq!(producer.queued(), 2);
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    assert_eq!(request_count(&db), 2);
    assert!(partial(&db));
    assert!(!running(&db));
}

#[tokio::test]
async fn telemetry_clear_rejects_queued_and_in_flight_old_epoch() {
    use crate::models::ops::{Switch, SwitchKind, SwitchReason};
    let (_store, db, at) = fixture();
    let (producer, worker) = Telemetry::with_capacity(db.clone(), 8);
    let serving = |epoch| TelemetryRecord::Serving {
        epoch,
        event: Switch {
            id: Uuid::new_v4().to_string(),
            at,
            kind: SwitchKind::Serving,
            from_slot: Some("cdx_a".into()),
            to_slot: None,
            reason: SwitchReason::PoolDisabled,
            model: None,
            before_id: None,
            after_id: None,
        },
    };
    let quota = |epoch| TelemetryRecord::Quota {
        epoch,
        sample: crate::ops_store::QuotaSample {
            account_id: "cdx_a".into(),
            observed_at: at + ChronoDuration::milliseconds(epoch as i64),
            five_hour: crate::models::QuotaWindow::default(),
            weekly: crate::models::QuotaWindow::default(),
        },
    };
    let old_job = producer.begin().unwrap();
    assert!(producer.submit(record(at, 0)));
    assert!(producer.submit(serving(0)));
    assert!(producer.submit(quota(0)));
    db.clear_telemetry(at).unwrap();
    producer.on_clear(1);
    assert!(!old_job.submit(record(at, 0)));
    drop(old_job);
    assert!(producer.submit(record(at, 1)));
    assert!(producer.submit(serving(1)));
    assert!(producer.submit(quota(1)));
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    assert_eq!(request_count(&db), 1);
    let connection = db.connection().unwrap();
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM switches", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT count(*) FROM quota_samples", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(connection);
    assert!(!partial(&db));
}

#[tokio::test]
async fn telemetry_shutdown_waits_for_existing_jobs_and_refuses_new_ones() {
    let (_store, db, at) = fixture();
    let (producer, worker) = Telemetry::with_capacity(db.clone(), 4);
    let job = producer.begin().unwrap();
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    producer.request_shutdown();
    let stopping = producer.clone();
    let stop = tokio::spawn(async move { stopping.shutdown().await });
    tokio::task::yield_now().await;
    assert!(producer.begin().is_none());
    assert!(!stop.is_finished());
    assert!(job.submit(record(at, job.epoch())));
    drop(job);
    assert!(stop.await.unwrap());
    task.await.unwrap();
    assert_eq!(request_count(&db), 1);
    assert!(!running(&db));
}

async fn until(mut check: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn telemetry_busy_writer_loses_batch_without_blocking_producer_then_reports_partial() {
    let (store, db, at) = fixture();
    let (producer, worker) = Telemetry::with_capacity(db.clone(), QUEUE_CAPACITY);
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    until(|| running(&db)).await;
    let external = rusqlite::Connection::open(store.0.ops_db_path()).unwrap();
    external.execute_batch("BEGIN IMMEDIATE").unwrap();
    for _ in 0..100 {
        assert!(producer.submit(record(at, 0)));
    }
    until(|| producer.generation() > 0).await;
    assert!(producer.begin().is_some());
    assert_eq!(request_count(&db), 0);
    external.execute_batch("ROLLBACK").unwrap();
    until(|| partial(&db)).await;
    assert!(producer.submit(record(at, 0)));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    assert_eq!(request_count(&db), 1);
    assert!(!running(&db));
}

#[tokio::test]
async fn telemetry_reopen_after_worker_crash_marks_partial_and_can_flush_cleanly() {
    let (store, db, _) = fixture();
    let (old, worker) = Telemetry::with_capacity(db.clone(), 4);
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    until(|| running(&db)).await;
    task.abort();
    let _ = task.await;
    drop(old);
    assert!(running(&db));
    assert!(!partial(&db));
    let reopened = Arc::new(OpsStore::open(&store.0).unwrap());
    let (producer, worker) = Telemetry::with_capacity(reopened.clone(), 4);
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    assert!(partial(&reopened));
    assert!(!running(&reopened));
}

#[test]
fn telemetry_retention_preserves_unfinished_runs_rules_and_recent_switch_links() {
    let (_store, db, at) = fixture();
    let old = at - ChronoDuration::days(31);
    let old_request = record(old, 0);
    let current = record(at, 0);
    let id = |record: &TelemetryRecord| match record {
        TelemetryRecord::Request(r) => r.id.clone(),
        _ => unreachable!(),
    };
    db.commit_telemetry(&[old_request.clone(), current.clone()], &HashSet::new())
        .unwrap();
    let connection = db.connection().unwrap();
    let switch = Uuid::new_v4().to_string();
    connection.execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'session','cdx_a','cdx_b','observed','unknown',?3,?4)",rusqlite::params![switch,at.timestamp_millis(),id(&old_request),id(&current)]).unwrap();
    for (status, run_id) in [("confirmed", "terminal"), ("sending", "unfinished")] {
        connection.execute("INSERT INTO runs(id,rule_id,account_id,due_at,local_date,minute,rule_version,status) VALUES(?1,'rule','cdx_a',?2,?3,?4,'{}',?5)",rusqlite::params![run_id,old.timestamp_millis(),old.date_naive().to_string(),if status=="confirmed" {"10:00"} else {"11:00"},status]).unwrap();
    }
    drop(connection);
    db.prune_telemetry(at).unwrap();
    assert_eq!(request_count(&db), 1);
    let connection = db.connection().unwrap();
    let before: Option<String> = connection
        .query_row(
            "SELECT before_id FROM switches WHERE id=?1",
            [switch],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, None);
    let runs: Vec<String> = connection
        .prepare("SELECT id FROM runs")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(runs, vec!["unfinished"]);
}

#[tokio::test]
async fn telemetry_shutdown_timeout_keeps_unclean_marker() {
    let (_store, db, _) = fixture();
    let (producer, worker) = Telemetry::with_capacity(db.clone(), 4);
    let job = producer.begin().unwrap();
    let task = tokio::spawn(worker.run(Arc::new(HashSet::new), Arc::new(|| {})));
    until(|| running(&db)).await;
    assert!(
        !tokio::time::timeout(Duration::from_secs(3), producer.shutdown())
            .await
            .unwrap()
    );
    drop(job);
    task.await.unwrap();
    assert!(running(&db));
    assert!(db
        .finish_telemetry_session_before(std::time::Instant::now() - Duration::from_millis(1))
        .is_err());
    assert!(running(&db));
}

#[tokio::test]
async fn telemetry_idle_serving_event_has_original_reason_and_no_session_comparison() {
    use crate::models::ops::*;
    use crate::models::{
        AccountState, FailoverReason, NoopEventSink, ProxyServerState, StoredCodexAccount,
    };
    let (_store, db, _) = fixture();
    let (producer, writer) = Telemetry::channel(db.clone());
    let mut state = crate::store::StoredState::default();
    for (id, order) in [("cdx_a", 2), ("cdx_b", 1)] {
        state.codex_accounts.push(StoredCodexAccount {
            id: id.into(),
            name: "ops-private-serving-name".into(),
            email: None,
            plan: None,
            is_default: false,
            order,
            state: AccountState::Idle,
            pool_enabled: true,
            weekly_lock: None,
            quota: None,
            last_used_at: None,
        });
    }
    let runtime = crate::runtime::ProxyRuntimeState::from_stored(&state, String::new());
    runtime.set_status(ProxyServerState::Running, None);
    runtime.set_serving_id(Some("cdx_a".into()));
    let job = producer.begin().unwrap();
    for _ in 0..2 {
        crate::runtime::sync_serving_account(
            &state,
            &runtime,
            &NoopEventSink,
            FailoverReason::QueueReordered,
            None,
            true,
            Some(&job),
        );
    }
    drop(job);
    let task = tokio::spawn(writer.run(Arc::new(HashSet::new), Arc::new(|| {})));
    assert!(producer.shutdown().await);
    task.await.unwrap();
    let at = Utc::now();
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
    assert_eq!(view.summary.requests, Counter(0));
    assert_eq!(view.switches.len(), 1);
    assert_eq!(view.switches[0].reason, SwitchReason::QueueReordered);
    let detail = crate::usage::get_switch_detail(
        &db,
        &SwitchQuery {
            switch_id: view.switches[0].id.clone(),
        },
    )
    .unwrap();
    assert_eq!(detail.reason, Some(MissingSampleReason::ServingOnly));
    assert!(detail.before.is_none());
    assert!(detail.after.is_none());
}
