use super::*;

#[derive(Clone)]
pub struct WakeupJob {
    pub run: Run,
    pub version: StoredRule,
}

pub enum WakeupOutcome {
    Skipped(RunReason),
    PreflightFailed,
    HttpFailed,
    Unconfirmed,
    Confirmed,
}

impl OpsStore {
    pub fn queued_wakeups(&self) -> Result<Vec<WakeupJob>, ErrorPayload> {
        let connection = self.connection()?;
        let sql = format!("SELECT {RUN_COLUMNS} FROM runs WHERE status='queued' AND claim_at IS NULL ORDER BY due_at,account_id,id LIMIT 100");
        let stored = connection
            .prepare(&sql)
            .map_err(|_| storage_error())?
            .query_map([], decode_stored_run)
            .map_err(|_| storage_error())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| storage_error())?;
        Ok(stored
            .into_iter()
            .map(|record| WakeupJob {
                run: record.run,
                version: record.version,
            })
            .collect())
    }

    pub fn begin_wakeup(
        &self,
        id: &str,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<Option<WakeupJob>, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let job = current_unclaimed(&tx, id, accounts, now, RunStatus::Queued)?;
        let result = if let Some(mut record) = job {
            tx.execute("UPDATE runs SET status='checking' WHERE id=?1 AND status='queued' AND claim_at IS NULL", [id]).map_err(|_| storage_error())?;
            record.run.status = RunStatus::Checking;
            Some(WakeupJob {
                run: record.run,
                version: record.version,
            })
        } else {
            None
        };
        tx.commit().map_err(|_| storage_error())?;
        Ok(result)
    }

    pub fn claim_wakeup(
        &self,
        id: &str,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<bool, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let valid = current_unclaimed(&tx, id, accounts, now, RunStatus::Checking)?.is_some();
        let claimed = valid && tx.execute("UPDATE runs SET status='sending',claim_at=?1 WHERE id=?2 AND status='checking' AND claim_at IS NULL AND sent_at IS NULL",
            params![now.timestamp_millis(), id]).map_err(|_| storage_error())? == 1;
        tx.commit().map_err(|_| storage_error())?;
        Ok(claimed)
    }

    pub fn mark_wakeup_sent(&self, id: &str, now: DateTime<Utc>) -> Result<bool, ErrorPayload> {
        self.connection()?.execute("UPDATE runs SET sent_at=?1 WHERE id=?2 AND status='sending' AND claim_at IS NOT NULL AND sent_at IS NULL",
            params![now.timestamp_millis(), id]).map(|changed| changed == 1).map_err(|_| storage_error())
    }

    pub fn verify_wakeup(&self, id: &str) -> Result<bool, ErrorPayload> {
        self.connection()?.execute("UPDATE runs SET status='verifying' WHERE id=?1 AND status='sending' AND claim_at IS NOT NULL AND sent_at IS NOT NULL", [id])
            .map(|changed| changed == 1).map_err(|_| storage_error())
    }

    pub fn finish_wakeup(
        &self,
        id: &str,
        outcome: WakeupOutcome,
        now: DateTime<Utc>,
    ) -> Result<bool, ErrorPayload> {
        let (status, reason, condition) = match outcome {
            WakeupOutcome::Skipped(reason) => {
                if matches!(reason, RunReason::Preflight | RunReason::Http) {
                    return Err(ErrorPayload::new(
                        ErrorCode::ErrInvalidState,
                        "Invalid skipped reason",
                    ));
                }
                (
                    "skipped",
                    Some(reason),
                    "claim_at IS NULL AND sent_at IS NULL AND status IN ('queued','checking')",
                )
            }
            WakeupOutcome::PreflightFailed => (
                "failed",
                Some(RunReason::Preflight),
                "claim_at IS NULL AND sent_at IS NULL AND status='checking'",
            ),
            WakeupOutcome::HttpFailed => (
                "failed",
                Some(RunReason::Http),
                "claim_at IS NOT NULL AND sent_at IS NOT NULL AND status='sending'",
            ),
            WakeupOutcome::Unconfirmed => (
                "unconfirmed",
                Some(RunReason::Unknown),
                "claim_at IS NOT NULL AND status IN ('sending','verifying')",
            ),
            WakeupOutcome::Confirmed => (
                "confirmed",
                None,
                "claim_at IS NOT NULL AND sent_at IS NOT NULL AND status='verifying'",
            ),
        };
        let reason = reason
            .map(|reason| {
                serde_json::to_value(reason)
                    .map_err(|_| storage_error())?
                    .as_str()
                    .map(String::from)
                    .ok_or_else(storage_error)
            })
            .transpose()?;
        // Only fixed SQL predicates above enter the statement; caller values remain parameters.
        self.connection()?.execute(&format!("UPDATE runs SET status=?1,reason=?2,finished_at=?3 WHERE id=?4 AND {condition}"),
            params![status, reason, now.timestamp_millis(), id]).map(|changed| changed == 1).map_err(|_| storage_error())
    }

    pub fn recover_wakeups(&self, now: DateTime<Utc>) -> Result<usize, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let before = tx.execute("UPDATE runs SET status='skipped',reason='interrupted',finished_at=?1 WHERE claim_at IS NULL AND status IN ('queued','checking')", [now.timestamp_millis()]).map_err(|_| storage_error())?;
        let after = tx.execute("UPDATE runs SET status='unconfirmed',reason='interrupted',finished_at=?1 WHERE claim_at IS NOT NULL AND status IN ('sending','verifying')", [now.timestamp_millis()]).map_err(|_| storage_error())?;
        tx.commit().map_err(|_| storage_error())?;
        Ok(before + after)
    }

    pub fn settle_abandoned_wakeup(
        &self,
        id: &str,
        timed_out: bool,
        now: DateTime<Utc>,
    ) -> Result<bool, ErrorPayload> {
        self.connection()?.execute(
            "UPDATE runs SET status=CASE WHEN claim_at IS NULL THEN CASE WHEN ?1 THEN 'failed' ELSE 'skipped' END ELSE 'unconfirmed' END,reason=CASE WHEN claim_at IS NULL AND ?1 THEN 'preflight' WHEN ?1 THEN 'unknown' ELSE 'interrupted' END,finished_at=?2 WHERE id=?3 AND status IN ('queued','checking','sending','verifying')",
            params![timed_out, now.timestamp_millis(), id],
        ).map(|changed| changed == 1).map_err(|_| storage_error())
    }
}

fn current_unclaimed(
    connection: &Connection,
    id: &str,
    accounts: &HashSet<String>,
    now: DateTime<Utc>,
    expected: RunStatus,
) -> Result<Option<StoredRun>, ErrorPayload> {
    let record = read_run(connection, id)?;
    if record.run.status != expected || record.claim_at.is_some() || record.run.sent_at.is_some() {
        return Ok(None);
    }
    let schedule = read_schedule(connection).map_err(|_| storage_error())?;
    let reason = if !accounts.contains(&record.run.account_id) {
        Some("removed")
    } else if now < record.run.due_at {
        Some("interrupted")
    } else if now - record.run.due_at >= Duration::minutes(5) {
        Some("expired")
    } else if !schedule.rules.iter().any(|rule| {
        rule == &record.version && rule.rule.enabled && rule.effective_from <= record.run.due_at
    }) {
        Some("changed")
    } else {
        None
    };
    if let Some(reason) = reason {
        connection.execute("UPDATE runs SET status='skipped',reason=?1,finished_at=?2 WHERE id=?3 AND claim_at IS NULL AND status IN ('queued','checking')",
            params![reason, now.timestamp_millis(), id]).map_err(|_| storage_error())?;
        return Ok(None);
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestRoot(std::path::PathBuf);
    impl Drop for TestRoot {
        fn drop(&mut self) {
            assert!(self.0.starts_with(std::env::temp_dir()));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Fixture {
        db: OpsStore,
        store: Store,
        _root: TestRoot,
        at: DateTime<Utc>,
        accounts: HashSet<String>,
    }
    impl Fixture {
        fn new() -> Self {
            let store = Store::for_test(
                std::env::temp_dir().join(format!("aisw-wakeup-{}", Uuid::new_v4())),
            )
            .unwrap();
            let db = OpsStore::open(&store).unwrap();
            let at = DateTime::parse_from_rfc3339("2026-12-17T11:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            let accounts = HashSet::from(["cdx_a".to_string(), "cdx_z".to_string()]);
            let write = ScheduleWrite {
                expected_revision: Counter(0),
                rules: ["cdx_z", "cdx_a"]
                    .iter()
                    .map(|id| Rule {
                        id: Uuid::new_v4().to_string(),
                        account_id: (*id).into(),
                        enabled: true,
                        days: vec![4],
                        time: "11:00".into(),
                    })
                    .collect(),
            };
            db.save_schedule(&write, &accounts, at - Duration::hours(1))
                .unwrap();
            let schedule = db.schedule_snapshot().unwrap();
            for rule in schedule.rules {
                db.insert_occurrence(
                    &RunCandidate {
                        revision: schedule.revision,
                        rule_id: rule.rule.id,
                        due_at: at,
                        local_date: at.date_naive(),
                        missed: false,
                    },
                    &accounts,
                    at,
                )
                .unwrap();
            }
            let root = TestRoot(store.root().to_path_buf());
            Self {
                store,
                at,
                db,
                accounts,
                _root: root,
            }
        }
        fn runs(&self) -> Vec<Run> {
            self.db
                .runs_for_day(self.at.date_naive(), &self.accounts, self.at)
                .unwrap()
        }
    }

    #[test]
    fn wakeups_fifo_and_durable_send_boundaries_are_compare_and_swap() {
        let f = Fixture::new();
        let jobs = f.db.queued_wakeups().unwrap();
        assert_eq!(
            jobs.iter()
                .map(|job| job.run.account_id.as_str())
                .collect::<Vec<_>>(),
            ["cdx_a", "cdx_z"]
        );
        let id = &jobs[0].run.id;
        assert!(!f.db.mark_wakeup_sent(id, f.at).unwrap());
        assert!(!f
            .db
            .finish_wakeup(id, WakeupOutcome::Confirmed, f.at)
            .unwrap());
        assert_eq!(
            f.db.begin_wakeup(id, &f.accounts, f.at)
                .unwrap()
                .unwrap()
                .run
                .status,
            RunStatus::Checking
        );
        assert!(f.db.begin_wakeup(id, &f.accounts, f.at).unwrap().is_none());
        assert!(f.db.claim_wakeup(id, &f.accounts, f.at).unwrap());
        assert!(!f.db.claim_wakeup(id, &f.accounts, f.at).unwrap());
        assert!(!f
            .db
            .finish_wakeup(id, WakeupOutcome::PreflightFailed, f.at)
            .unwrap());
        assert!(f.db.mark_wakeup_sent(id, f.at).unwrap());
        assert!(!f.db.mark_wakeup_sent(id, f.at).unwrap());
        assert!(f.db.verify_wakeup(id).unwrap());
        assert!(f
            .db
            .finish_wakeup(id, WakeupOutcome::Confirmed, f.at)
            .unwrap());
        assert!(!f
            .db
            .finish_wakeup(id, WakeupOutcome::Unconfirmed, f.at)
            .unwrap());
        let run = f.runs().into_iter().find(|run| &run.id == id).unwrap();
        assert_eq!(run.status, RunStatus::Confirmed);
        assert_eq!(run.sent_at, Some(f.at));
        assert_eq!(run.finished_at, Some(f.at));
        assert!(!run.retryable);
    }

    #[test]
    fn wakeups_recheck_rule_account_expiry_and_database_before_claim() {
        for case in ["changed", "removed", "expired", "busy"] {
            let f = Fixture::new();
            let job = f.db.queued_wakeups().unwrap().remove(0);
            f.db.begin_wakeup(&job.run.id, &f.accounts, f.at)
                .unwrap()
                .unwrap();
            let mut accounts = f.accounts.clone();
            let now = if case == "expired" {
                f.at + Duration::minutes(5)
            } else {
                f.at
            };
            if case == "changed" {
                let mut schedule = f.db.schedule_snapshot().unwrap();
                for rule in &mut schedule.rules {
                    if rule.rule.id == job.run.rule_id {
                        rule.rule.enabled = false;
                    }
                }
                f.db.save_schedule(
                    &ScheduleWrite {
                        expected_revision: schedule.revision,
                        rules: schedule.rules.into_iter().map(|r| r.rule).collect(),
                    },
                    &accounts,
                    now,
                )
                .unwrap();
            }
            if case == "removed" {
                accounts.remove(&job.run.account_id);
            }
            if case == "busy" {
                let blocker = Connection::open(f.store.ops_db_path()).unwrap();
                blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
                assert!(f.db.claim_wakeup(&job.run.id, &accounts, now).is_err());
                blocker.execute_batch("ROLLBACK").unwrap();
            } else {
                assert!(!f.db.claim_wakeup(&job.run.id, &accounts, now).unwrap());
            }
            assert!(!f.db.mark_wakeup_sent(&job.run.id, now).unwrap());
        }
    }

    #[test]
    fn wakeups_abandoned_state_prevents_late_claim_and_preserves_manual_retry_rules() {
        for timed_out in [false, true] {
            let f = Fixture::new();
            let jobs = f.db.queued_wakeups().unwrap();
            for job in &jobs {
                f.db.begin_wakeup(&job.run.id, &f.accounts, f.at).unwrap();
            }
            f.db.claim_wakeup(&jobs[1].run.id, &f.accounts, f.at)
                .unwrap();
            for job in &jobs {
                assert!(f
                    .db
                    .settle_abandoned_wakeup(&job.run.id, timed_out, f.at)
                    .unwrap());
            }
            assert!(!f
                .db
                .claim_wakeup(&jobs[0].run.id, &f.accounts, f.at)
                .unwrap());
            assert!(!f.db.mark_wakeup_sent(&jobs[1].run.id, f.at).unwrap());
            for run in f.runs() {
                if run.id == jobs[0].run.id {
                    assert_eq!(
                        run.status,
                        if timed_out {
                            RunStatus::Failed
                        } else {
                            RunStatus::Skipped
                        }
                    );
                    assert_eq!(
                        run.reason,
                        Some(if timed_out {
                            RunReason::Preflight
                        } else {
                            RunReason::Interrupted
                        })
                    );
                    assert_eq!(run.retryable, timed_out);
                } else {
                    assert_eq!(run.status, RunStatus::Unconfirmed);
                    assert!(!run.retryable);
                    assert!(run.sent_at.is_none());
                }
            }
            assert_eq!(f.db.recover_wakeups(f.at).unwrap(), 0);
        }
    }

    #[test]
    fn wakeups_reopen_never_replays_claimed_or_interrupted_jobs() {
        let f = Fixture::new();
        let jobs = f.db.queued_wakeups().unwrap();
        let claimed = &jobs[0].run.id;
        f.db.begin_wakeup(claimed, &f.accounts, f.at).unwrap();
        f.db.claim_wakeup(claimed, &f.accounts, f.at).unwrap();
        let reopened = OpsStore::open(&f.store).unwrap();
        assert_eq!(reopened.recover_wakeups(f.at).unwrap(), 2);
        assert_eq!(reopened.recover_wakeups(f.at).unwrap(), 0);
        assert!(reopened.queued_wakeups().unwrap().is_empty());
        let runs = reopened
            .runs_for_day(f.at.date_naive(), &f.accounts, f.at)
            .unwrap();
        for run in runs {
            assert_eq!(
                run.status,
                if &run.id == claimed {
                    RunStatus::Unconfirmed
                } else {
                    RunStatus::Skipped
                }
            );
            assert!(!run.retryable);
            assert_eq!(run.sent_at, None);
            assert_eq!(run.finished_at, Some(f.at));
        }
        assert!(!reopened.claim_wakeup(claimed, &f.accounts, f.at).unwrap());
    }
}
