use super::*;
use crate::ops_store::{
    AttemptFinal, AttemptOutcome, RequestFinal, RequestStatus, TelemetryRecord,
};
use crate::store::Store;
use chrono::TimeZone;
use std::collections::HashSet;
use uuid::Uuid;

struct TempStore(Store);
impl std::ops::Deref for TempStore {
    type Target = Store;
    fn deref(&self) -> &Store {
        &self.0
    }
}
impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.root());
    }
}

fn fixture() -> (TempStore, DateTime<Utc>, UsageQuery) {
    let store = TempStore(
        Store::for_test(std::env::temp_dir().join(format!("aisw-usage-{}", Uuid::new_v4())))
            .unwrap(),
    );
    let at = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap();
    let query = UsageQuery {
        from: at - Duration::hours(1),
        to: at + Duration::hours(1),
        account_id: None,
        model: None,
        offset: None,
    };
    (store, at, query)
}

fn request(at: DateTime<Utc>, slot: &str, input: Option<u64>, cached: Option<u64>) -> RequestFinal {
    RequestFinal {
        routing_reason: None,
        id: Uuid::new_v4().to_string(),
        epoch: 0,
        started_at: at - Duration::milliseconds(100),
        ended_at: at,
        session_tag: Some("a".repeat(64)),
        model: "gpt-5.4".into(),
        status: RequestStatus::Success,
        final_slot: Some(slot.into()),
        ttft_ms: Some(25),
        duration_ms: 100,
        attempts: vec![AttemptFinal {
            ordinal: 1,
            account_id: slot.into(),
            started_at: at - Duration::milliseconds(100),
            ended_at: at,
            http_status: Some(200),
            outcome: AttemptOutcome::Success,
            input,
            cached,
            output: Some(1),
            complete: true,
        }],
    }
}

fn insert(db: &OpsStore, requests: Vec<RequestFinal>) {
    let records: Vec<_> = requests.into_iter().map(TelemetryRecord::Request).collect();
    assert_eq!(
        db.commit_telemetry(&records, &HashSet::from(["gpt-5.4".into()]))
            .unwrap(),
        records.len()
    );
}

#[test]
fn usage_weighted_cache_and_nearest_rank_populations() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    insert(
        &db,
        vec![
            request(at, "cdx_a", Some(100), Some(90)),
            request(at + Duration::seconds(1), "cdx_b", Some(10), Some(0)),
        ],
    );
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.summary.requests, Counter(2));
    assert_eq!(view.summary.input, Some(Counter(110)));
    assert_eq!(view.summary.cached, Some(Counter(90)));
    assert_eq!(view.summary.uncached, Some(Counter(20)));
    assert!((view.summary.hit_pct.unwrap() - 100.0 * 90.0 / 110.0).abs() < 1e-9);
    assert!((view.summary.miss_pct.unwrap() - 100.0 * 20.0 / 110.0).abs() < 1e-9);
    assert_eq!(view.summary.requests_with_hit_pct, Some(50.0));
    assert_eq!(view.summary.p50_input, Some(Counter(10)));
    assert_eq!(view.summary.p95_input, Some(Counter(100)));
    assert_eq!(view.summary.coverage.paired_n, Counter(2));
}

#[test]
fn usage_missing_and_zero_usage_never_become_fake_percentages() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let mut incomplete = request(at + Duration::seconds(2), "cdx_a", Some(500), Some(499));
    incomplete.attempts[0].complete = false;
    insert(
        &db,
        vec![
            request(at, "cdx_a", Some(100), None),
            request(at + Duration::seconds(1), "cdx_a", Some(0), Some(0)),
            incomplete,
        ],
    );
    let stats = get_usage(&db, &query).unwrap().summary;
    assert_eq!(stats.input, Some(Counter(100)));
    assert_eq!(stats.cached, Some(Counter(0)));
    assert_eq!(stats.uncached, Some(Counter(0)));
    assert_eq!(stats.hit_pct, None);
    assert_eq!(stats.miss_pct, None);
    assert_eq!(stats.requests_with_hit_pct, None);
    assert_eq!(stats.coverage.input_n, Counter(2));
    assert_eq!(stats.coverage.paired_n, Counter(1));
    assert_eq!(stats.coverage.prompt_n, Counter(2));
    assert_eq!(stats.coverage.duration_n, Counter(3));
}

#[test]
fn usage_retries_failovers_and_final_slot_only_prompt_latency() {
    let (store, at, mut query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let mut r = request(at, "cdx_b", Some(100), Some(50));
    let mut first = r.attempts[0].clone();
    first.account_id = "cdx_a".into();
    first.outcome = AttemptOutcome::Http;
    first.http_status = Some(429);
    first.complete = false;
    let mut second = first.clone();
    second.ordinal = 2;
    second.http_status = Some(500);
    second.complete = true;
    second.input = Some(10);
    second.cached = Some(2);
    second.output = Some(0);
    r.attempts[0].ordinal = 3;
    r.attempts.insert(0, second);
    r.attempts.insert(0, first);
    insert(&db, vec![r]);
    let all = get_usage(&db, &query).unwrap();
    assert_eq!(all.summary.requests, Counter(1));
    assert_eq!(all.summary.attempts, Counter(3));
    assert_eq!(all.summary.retries, Counter(1));
    assert_eq!(all.summary.failovers, Counter(1));
    assert_eq!(
        all.by_slot.iter().map(|g| g.stats.requests.0).sum::<u128>(),
        2
    );
    query.account_id = Some("cdx_a".into());
    let a = get_usage(&db, &query).unwrap().summary;
    assert_eq!(a.successes, Counter(1));
    assert_eq!(a.attempts, Counter(2));
    assert_eq!(a.retries, Counter(1));
    assert_eq!(a.failovers, Counter(0));
    assert_eq!(a.input, Some(Counter(10)));
    assert_eq!(a.p50_input, None);
    assert_eq!(a.coverage.duration_n, Counter(0));
    assert_eq!(a.p50_ttft_ms, None);
    query.account_id = Some("cdx_b".into());
    let b = get_usage(&db, &query).unwrap().summary;
    assert_eq!(b.failovers, Counter(1));
    assert_eq!(b.p50_input, Some(Counter(100)));
    assert_eq!(b.p50_ttft_ms, Some(Counter(25)));
}

#[test]
fn usage_exact_boundaries_buckets_and_historical_filters() {
    let (store, at, mut query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    insert(
        &db,
        vec![
            request(at, "cdx_deleted", Some(10), Some(2)),
            request(
                at + Duration::milliseconds(1),
                "cdx_deleted",
                Some(20),
                Some(4),
            ),
        ],
    );
    query.from = at + Duration::nanoseconds(1);
    query.to = at + Duration::milliseconds(1);
    assert_eq!(get_usage(&db, &query).unwrap().summary.requests, Counter(0));
    query.to += Duration::nanoseconds(1);
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.summary.input, Some(Counter(20)));
    assert_eq!(view.buckets.len(), 1);
    assert_eq!(view.buckets[0].start, query.from);
    assert_eq!(view.buckets[0].end, query.to);
    query.from = at;
    query.to = at + Duration::days(2);
    query.account_id = Some("cdx_deleted".into());
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.buckets.len(), 3);
    assert_eq!(view.summary.requests, Counter(2));
    query.model = Some("gpt-5.4".into());
    assert!(get_usage(&db, &query).is_ok());
    query.model = Some("never-observed".into());
    assert!(get_usage(&db, &query).is_err());
    query.model = Some("unknown".into());
    assert_eq!(get_usage(&db, &query).unwrap().summary.requests, Counter(0));
}

#[test]
fn usage_switch_pagination_leaves_aggregates_and_export_anonymous() {
    let (store, at, mut query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    insert(&db, vec![request(at, "cdx_private", Some(10), Some(2))]);
    let mut ids = Vec::new();
    let records: Vec<_> = (0..51)
        .map(|_| {
            let id = Uuid::new_v4().to_string();
            ids.push(id.clone());
            TelemetryRecord::Serving {
                epoch: 0,
                event: Switch {
                    id,
                    at,
                    kind: SwitchKind::Serving,
                    from_slot: Some("cdx_private".into()),
                    to_slot: Some("cdx_other".into()),
                    reason: SwitchReason::QueueReordered,
                    model: None,
                    before_id: None,
                    after_id: None,
                },
            }
        })
        .collect();
    db.commit_telemetry(&records, &HashSet::new()).unwrap();
    ids.sort();
    ids.reverse();
    let first = get_usage(&db, &query).unwrap();
    assert_eq!(first.switches.len(), 50);
    assert_eq!(first.switches[0].id, ids[0]);
    assert_eq!(first.next_offset, Some(50));
    query.offset = first.next_offset;
    let second = get_usage(&db, &query).unwrap();
    assert_eq!(second.switches[0].id, ids[50]);
    assert_eq!(second.next_offset, None);
    assert_eq!(first.summary, second.summary);
    let exported = export_usage(
        &db,
        ExportQuery {
            from: query.from,
            to: query.to,
            account_id: None,
            model: None,
        },
    )
    .unwrap();
    let raw = serde_json::to_string(&exported).unwrap();
    assert!(!raw.contains("cdx_private"));
    assert!(!raw.contains(&"a".repeat(64)));
    assert!(!raw.contains("switches"));
    assert_eq!(exported.by_slot[0].key, "Slot 1");
    assert_eq!(exported.summary, first.summary);
}

#[test]
fn usage_clear_drops_all_stale_record_kinds_and_preserves_schedule() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let schedule = ScheduleWrite {
        expected_revision: Counter(0),
        rules: vec![Rule {
            id: Uuid::new_v4().to_string(),
            account_id: "cdx_a".into(),
            enabled: true,
            days: vec![1],
            time: "10:00".into(),
        }],
    };
    db.save_schedule(&schedule, &HashSet::from(["cdx_a".into()]), at)
        .unwrap();
    let records = vec![
        TelemetryRecord::Request(request(at, "cdx_a", Some(100), Some(10))),
        TelemetryRecord::Serving {
            epoch: 0,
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
        },
        TelemetryRecord::Quota {
            epoch: 0,
            sample: crate::ops_store::QuotaSample {
                account_id: "cdx_a".into(),
                observed_at: at,
                five_hour: crate::models::QuotaWindow {
                    label: "5-hour".into(),
                    remaining_pct: Some(80.0),
                    reset_at: None,
                },
                weekly: crate::models::QuotaWindow {
                    label: "Weekly".into(),
                    remaining_pct: None,
                    reset_at: None,
                },
            },
        },
    ];
    let registry = HashSet::from(["gpt-5.4".into()]);
    db.commit_telemetry(&records, &registry).unwrap();
    db.mark_telemetry_partial(at).unwrap();
    let cleared = db.clear_telemetry(at).unwrap();
    assert_eq!(cleared.epoch, Counter(1));
    assert_eq!(db.epoch(), 1);
    assert_eq!(db.commit_telemetry(&records, &registry).unwrap(), 0);
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.summary.requests, Counter(0));
    assert!(view.switches.is_empty());
    assert_eq!(view.storage, StorageState::Ok);
    assert_eq!(
        db.connection()
            .unwrap()
            .query_row("SELECT count(*) FROM quota_samples", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(db.schedule_snapshot().unwrap().revision, Counter(1));
    assert_eq!(db.schedule_snapshot().unwrap().rules.len(), 1);
}

#[test]
fn usage_switch_detail_uses_retained_pair_and_latest_slot_quota() {
    let (store, at, _) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let before = request(at, "cdx_a", Some(10_000), Some(8_000));
    let after = request(
        at + Duration::minutes(1),
        "cdx_b",
        Some(11_000),
        Some(2_000),
    );
    let id = Uuid::new_v4().to_string();
    insert(&db, vec![before.clone(), after.clone()]);
    db.connection().unwrap().execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'session','cdx_a','cdx_b','observed','gpt-5.4',?3,?4)",params![id,after.ended_at.timestamp_millis(),before.id,after.id]).unwrap();
    let quota = |when, slot: &str, pct| TelemetryRecord::Quota {
        epoch: 0,
        sample: crate::ops_store::QuotaSample {
            account_id: slot.into(),
            observed_at: when,
            five_hour: crate::models::QuotaWindow {
                label: "discarded".into(),
                remaining_pct: Some(pct),
                reset_at: None,
            },
            weekly: crate::models::QuotaWindow::default(),
        },
    };
    db.commit_telemetry(
        &[
            quota(at - Duration::minutes(5), "cdx_a", 80.0),
            quota(at - Duration::minutes(6), "cdx_a", 90.0),
            quota(after.ended_at + Duration::milliseconds(1), "cdx_b", 30.0),
        ],
        &HashSet::new(),
    )
    .unwrap();
    let query = SwitchQuery {
        switch_id: id.clone(),
    };
    let detail = get_switch_detail(&db, &query).unwrap();
    assert_eq!(detail.reason, None);
    assert_eq!(detail.delta_uncached, Some(SignedCounter(7_000)));
    assert!((detail.delta_hit_pp.unwrap() - (100.0 * 2_000.0 / 11_000.0 - 80.0)).abs() < 1e-9);
    let b = detail.before.unwrap();
    assert_eq!(b.five_hour.unwrap().remaining_pct, Some(80.0));
    assert_eq!(b.observed_at, Some(at - Duration::minutes(5)));
    assert!(detail.after.unwrap().five_hour.is_none());
    db.connection()
        .unwrap()
        .execute(
            "UPDATE requests SET session_tag=?1 WHERE id=?2",
            params!["b".repeat(64), after.id],
        )
        .unwrap();
    let invalid = get_switch_detail(&db, &query).unwrap();
    assert_eq!(invalid.reason, Some(MissingSampleReason::MissingSample));
    assert!(invalid.before.is_none());
    assert!(invalid.delta_uncached.is_none());
    db.connection().unwrap().execute("UPDATE switches SET kind='serving',model=NULL,before_id=NULL,after_id=NULL WHERE id=?1",[id]).unwrap();
    assert_eq!(
        get_switch_detail(&db, &query).unwrap().reason,
        Some(MissingSampleReason::ServingOnly)
    );
}

#[test]
fn usage_writer_normalizes_allowlist_and_rolls_back_invalid_batch() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let mut unknown = request(at, "cdx_a", Some(10), Some(11));
    unknown.model = "unregistered-sensitive-value".into();
    unknown.session_tag = Some("raw-session-value".into());
    let records = vec![TelemetryRecord::Request(unknown.clone())];
    assert_eq!(db.commit_telemetry(&records, &HashSet::new()).unwrap(), 1);
    assert_eq!(db.commit_telemetry(&records, &HashSet::new()).unwrap(), 0);
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.by_model[0].key, "unknown");
    assert_eq!(view.summary.input, Some(Counter(10)));
    assert_eq!(view.summary.cached, None);
    let saved = db
        .connection()
        .unwrap()
        .query_row(
            "SELECT model,session_tag FROM requests WHERE id=?1",
            [&unknown.id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .unwrap();
    assert_eq!(saved, ("unknown".into(), None));
    let valid = request(at, "cdx_b", Some(20), Some(10));
    let mut invalid = valid.clone();
    invalid.id = Uuid::new_v4().to_string();
    invalid.attempts[0].ordinal = 2;
    assert!(db
        .commit_telemetry(
            &[
                TelemetryRecord::Request(valid),
                TelemetryRecord::Request(invalid)
            ],
            &HashSet::from(["gpt-5.4".into()])
        )
        .is_err());
    assert_eq!(get_usage(&db, &query).unwrap().summary.requests, Counter(1));
}

#[test]
fn usage_large_totals_and_request_statuses_keep_independent_coverage() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let mut error = request(at, "cdx_a", Some(u64::MAX), None);
    error.status = RequestStatus::Error;
    error.attempts[0].outcome = AttemptOutcome::Http;
    error.attempts[0].http_status = Some(500);
    error.attempts[0].output = None;
    let mut cancelled = error.clone();
    cancelled.id = Uuid::new_v4().to_string();
    cancelled.status = RequestStatus::Cancelled;
    cancelled.attempts[0].outcome = AttemptOutcome::Aborted;
    let mut no_send = error.clone();
    no_send.id = Uuid::new_v4().to_string();
    no_send.attempts.clear();
    no_send.final_slot = None;
    insert(&db, vec![error, cancelled, no_send]);
    let stats = get_usage(&db, &query).unwrap().summary;
    assert_eq!(stats.input, Some(Counter(2 * u64::MAX as u128)));
    assert_eq!(stats.output, None);
    assert_eq!(stats.requests, Counter(3));
    assert_eq!(stats.attempts, Counter(2));
    assert_eq!(stats.errors, Counter(2));
    assert_eq!(stats.cancelled, Counter(1));
    assert_eq!(stats.coverage.input_n, Counter(2));
    assert_eq!(stats.coverage.output_n, Counter(0));
    assert_eq!(stats.coverage.duration_n, Counter(0));
    assert_eq!(stats.p95_duration_ms, None);
    let raw = serde_json::to_value(stats).unwrap();
    assert_eq!(
        raw["input"],
        serde_json::json!((2 * u64::MAX as u128).to_string())
    );
}

#[test]
fn usage_switch_detail_rejects_mismatched_overlapping_and_expired_pairs() {
    let (store, at, _) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let before = request(at, "cdx_a", Some(100), Some(80));
    let after = request(at + Duration::minutes(1), "cdx_b", Some(110), None);
    insert(&db, vec![before.clone(), after.clone()]);
    let id = Uuid::new_v4().to_string();
    db.connection().unwrap().execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'session','cdx_a','cdx_b','observed','gpt-5.4',?3,?4)",params![id,after.ended_at.timestamp_millis(),before.id,after.id]).unwrap();
    let query = SwitchQuery { switch_id: id };
    let missing = get_switch_detail(&db, &query).unwrap();
    assert_eq!(missing.reason, Some(MissingSampleReason::MissingUsage));
    assert!(missing.before.is_some());
    assert!(missing.after.is_some());
    assert_eq!(missing.delta_uncached, None);
    for (column, value) in [
        ("model", "unknown"),
        ("status", "error"),
        ("final_slot", "cdx_a"),
    ] {
        db.connection()
            .unwrap()
            .execute(
                &format!("UPDATE requests SET {column}=?1 WHERE id=?2"),
                params![value, after.id],
            )
            .unwrap();
        assert_eq!(
            get_switch_detail(&db, &query).unwrap().reason,
            Some(MissingSampleReason::MissingSample)
        );
        db.connection().unwrap().execute("UPDATE requests SET model='gpt-5.4',status='success',final_slot='cdx_b' WHERE id=?1",[&after.id]).unwrap();
    }
    for start in [
        at - Duration::milliseconds(1),
        at + Duration::minutes(30) + Duration::milliseconds(1),
    ] {
        db.connection()
            .unwrap()
            .execute(
                "UPDATE requests SET started_at=?1,ended_at=?2 WHERE id=?3",
                params![
                    start.timestamp_millis(),
                    (start + Duration::milliseconds(100)).timestamp_millis(),
                    after.id
                ],
            )
            .unwrap();
        assert_eq!(
            get_switch_detail(&db, &query).unwrap().reason,
            Some(MissingSampleReason::MissingSample)
        );
    }
    db.connection()
        .unwrap()
        .execute(
            "UPDATE requests SET started_at=?1,ended_at=?2 WHERE id=?3",
            params![
                after.started_at.timestamp_millis(),
                after.ended_at.timestamp_millis(),
                after.id
            ],
        )
        .unwrap();
    let third = request(at + Duration::seconds(10), "cdx_a", Some(100), Some(80));
    insert(&db, vec![third.clone()]);
    assert_eq!(
        get_switch_detail(&db, &query).unwrap().reason,
        Some(MissingSampleReason::MissingSample)
    );
    db.connection()
        .unwrap()
        .execute("DELETE FROM requests WHERE id=?1", [third.id])
        .unwrap();
    db.connection()
        .unwrap()
        .execute("DELETE FROM requests WHERE id=?1", [before.id])
        .unwrap();
    let expired = get_switch_detail(&db, &query).unwrap();
    assert_eq!(expired.reason, Some(MissingSampleReason::MissingSample));
    assert!(expired.event.before_id.is_none());
}

#[test]
fn usage_last_representable_bucket_does_not_overflow() {
    let (store, _, _) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let query = UsageQuery {
        from: DateTime::<Utc>::MAX_UTC - Duration::minutes(1),
        to: DateTime::<Utc>::MAX_UTC,
        account_id: None,
        model: None,
        offset: None,
    };
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.buckets.len(), 1);
    assert_eq!(view.buckets[0].end, query.to);
}

#[test]
fn usage_switch_sample_clips_quota_window_at_minimum_timestamp() {
    let (store, _, _) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let at = DateTime::<Utc>::MIN_UTC + Duration::seconds(1);
    let before = request(at, "cdx_a", Some(10), Some(8));
    let after = request(at + Duration::minutes(1), "cdx_b", Some(10), Some(2));
    insert(&db, vec![before.clone(), after.clone()]);
    let id = Uuid::new_v4().to_string();
    db.connection().unwrap().execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'session','cdx_a','cdx_b','observed','gpt-5.4',?3,?4)",params![id,after.ended_at.timestamp_millis(),before.id,after.id]).unwrap();
    let detail = get_switch_detail(&db, &SwitchQuery { switch_id: id }).unwrap();
    assert_eq!(detail.delta_uncached, Some(SignedCounter(6)));
    assert!(detail.before.unwrap().observed_at.is_none());
}

#[test]
fn usage_session_switch_is_atomic_idempotent_and_uses_related_attempt_reason() {
    let (store, at, query) = fixture();
    let db = OpsStore::open(&store).unwrap();
    let before = request(at, "cdx_a", Some(10_000), Some(8_000));
    let mut after = request(
        at + Duration::minutes(1),
        "cdx_b",
        Some(11_000),
        Some(2_000),
    );
    let mut failed = after.attempts[0].clone();
    failed.account_id = "cdx_a".into();
    failed.http_status = Some(429);
    failed.outcome = AttemptOutcome::Http;
    failed.complete = false;
    after.attempts[0].ordinal = 2;
    after.attempts.insert(0, failed);
    insert(&db, vec![before.clone(), after.clone()]);
    let view = get_usage(&db, &query).unwrap();
    assert_eq!(view.switches.len(), 1);
    let event = &view.switches[0];
    assert_eq!(event.kind, SwitchKind::Session);
    assert_eq!(event.before_id, Some(before.id));
    assert_eq!(event.after_id, Some(after.id.clone()));
    assert_eq!(event.reason, SwitchReason::RateLimit429);
    let detail = get_switch_detail(
        &db,
        &SwitchQuery {
            switch_id: event.id.clone(),
        },
    )
    .unwrap();
    assert_eq!(detail.delta_uncached, Some(SignedCounter(7_000)));
    let records = vec![TelemetryRecord::Request(after)];
    assert_eq!(
        db.commit_telemetry(&records, &HashSet::from(["gpt-5.4".into()]))
            .unwrap(),
        0
    );
    assert_eq!(get_usage(&db, &query).unwrap().switches.len(), 1);
}

#[test]
fn usage_session_switch_rejects_unknown_model_overlap_failure_and_expired_gap() {
    for case in ["model", "overlap", "failure", "gap", "same_slot"] {
        let (store, at, query) = fixture();
        let db = OpsStore::open(&store).unwrap();
        let mut before = request(at, "cdx_a", Some(10), Some(8));
        let mut after = request(at + Duration::seconds(1), "cdx_b", Some(11), Some(2));
        match case {
            "model" => {
                before.model = "unknown".into();
                after.model = "unknown".into();
            }
            "overlap" => {
                after.started_at = before.ended_at - Duration::milliseconds(1);
            }
            "failure" => {
                before.status = RequestStatus::Error;
                before.attempts[0].outcome = AttemptOutcome::Http;
            }
            "gap" => {
                after.started_at = at + Duration::minutes(30) + Duration::milliseconds(1);
                after.ended_at = after.started_at + Duration::milliseconds(100);
            }
            "same_slot" => {
                after.final_slot = Some("cdx_a".into());
                after.attempts[0].account_id = "cdx_a".into();
            }
            _ => unreachable!(),
        }
        insert(&db, vec![before, after]);
        assert!(
            get_usage(&db, &query).unwrap().switches.is_empty(),
            "{case}"
        );
    }
}
