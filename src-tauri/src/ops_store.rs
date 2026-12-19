mod maintenance;
mod alerts;
pub(crate) mod privacy;
mod telemetry;
mod wakeups;
pub use telemetry::*;
pub use wakeups::*;

use crate::models::ops::*;
use crate::models::{ErrorCode, ErrorPayload};
use crate::store::Store;
use chrono::{DateTime, Duration, NaiveDate, Timelike, Utc};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use uuid::Uuid;

const SCHEMA_VERSION: u32 = 1;

pub fn storage_error() -> ErrorPayload {
    ErrorPayload::new(
        ErrorCode::ErrInvalidState,
        "Operations storage is unavailable",
    )
}

fn conflict() -> ErrorPayload {
    ErrorPayload::new(
        ErrorCode::ErrConflict,
        "Operations data changed; reload before saving",
    )
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredRule {
    pub rule: Rule,
    pub effective_from: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ScheduleSnapshot {
    pub revision: Counter,
    pub rules: Vec<StoredRule>,
}

pub struct TodayData {
    pub schedule: ScheduleSnapshot,
    pub runs: Vec<Run>,
    pub occupied_minutes: HashSet<(String, String)>,
    pub recent: Vec<Switch>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub storage: StorageState,
    pub quota_observed: HashMap<String, DateTime<Utc>>,
}

pub struct OpsStore {
    connection: Mutex<Connection>,
    epoch: AtomicU64,
}

impl OpsStore {
    pub fn interrupt_unclaimed(&self, now: DateTime<Utc>) -> Result<usize, ErrorPayload> {
        self.connection()?.execute(
            "UPDATE runs SET status='skipped',reason='interrupted',finished_at=?1 WHERE claim_at IS NULL AND status IN ('queued','checking')",
            [now.timestamp_millis()],
        ).map_err(|_| storage_error())
    }

    pub fn open(store: &Store) -> Result<Self, ErrorPayload> {
        let path = store.ops_db_path();
        for suffix in ["", "-wal", "-shm"] {
            let file = path.with_file_name(format!("ops.db{suffix}"));
            privacy::prepare_private_file(&file).map_err(|_| storage_error())?;
        }
        let mut connection = Connection::open(&path).map_err(|_| storage_error())?;
        connection
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(|_| storage_error())?;
        connection
            .execute_batch(
                "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
            )
            .map_err(|_| storage_error())?;
        migrate(&mut connection).map_err(|_| storage_error())?;
        let epoch = connection
            .query_row("SELECT epoch FROM meta WHERE id=1", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|_| storage_error())?;
        Ok(Self {
            connection: Mutex::new(connection),
            epoch: AtomicU64::new(u64::try_from(epoch).map_err(|_| storage_error())?),
        })
    }

    pub(crate) fn connection(&self) -> Result<MutexGuard<'_, Connection>, ErrorPayload> {
        self.connection.lock().map_err(|_| storage_error())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn today_data(
        &self,
        date: NaiveDate,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<TodayData, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection.transaction().map_err(|_| storage_error())?;
        let schedule = read_schedule(&tx).map_err(|_| storage_error())?;
        let runs = read_day_runs(&tx, date, accounts, now, &schedule.rules)?;
        let occupied_minutes = {
            let mut stmt = tx
                .prepare("SELECT account_id,minute FROM runs WHERE local_date=?1")
                .map_err(|_| storage_error())?;
            let rows = stmt
                .query_map([date.to_string()], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|_| storage_error())?;
            rows.collect::<rusqlite::Result<HashSet<_>>>()
                .map_err(|_| storage_error())?
        };
        let recent = {
            let mut stmt=tx.prepare("SELECT id,at,kind,from_slot,to_slot,reason,model,before_id,after_id FROM switches WHERE at>=?1 AND at<?2 ORDER BY at DESC,id DESC LIMIT 50").map_err(|_|storage_error())?;
            let rows = stmt
                .query_map(
                    params![from.timestamp_millis(), to.timestamp_millis()],
                    read_switch,
                )
                .map_err(|_| storage_error())?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|_| storage_error())?
        };
        let last: Option<i64> = tx
            .query_row(
                "SELECT max(ended_at) FROM requests WHERE status='success'",
                [],
                |r| r.get(0),
            )
            .map_err(|_| storage_error())?;
        let last_success_at = last
            .map(timestamp)
            .transpose()
            .map_err(|_| storage_error())?;
        let partial: Option<i64> = tx
            .query_row("SELECT partial_since FROM meta WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| storage_error())?;
        let quota_observed = {
            let mut stmt=tx.prepare("SELECT account_id,max(observed_at) FROM quota_samples WHERE observed_at<=?1 GROUP BY account_id").map_err(|_|storage_error())?;
            let rows = stmt
                .query_map([now.timestamp_millis()], |r| {
                    Ok((r.get(0)?, timestamp(r.get(1)?)?))
                })
                .map_err(|_| storage_error())?;
            rows.collect::<rusqlite::Result<HashMap<_, _>>>()
                .map_err(|_| storage_error())?
        };
        tx.commit().map_err(|_| storage_error())?;
        Ok(TodayData {
            schedule,
            runs,
            occupied_minutes,
            recent,
            last_success_at,
            storage: if partial.is_some() {
                StorageState::Partial
            } else {
                StorageState::Ok
            },
            quota_observed,
        })
    }

    pub fn schedule_snapshot(&self) -> Result<ScheduleSnapshot, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection.transaction().map_err(|_| storage_error())?;
        let snapshot = read_schedule(&tx).map_err(|_| storage_error())?;
        tx.commit().map_err(|_| storage_error())?;
        Ok(snapshot)
    }

    pub fn save_schedule(
        &self,
        write: &ScheduleWrite,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<ScheduleSnapshot, ErrorPayload> {
        write.validate()?;
        if write
            .rules
            .iter()
            .any(|rule| !accounts.contains(&rule.account_id))
        {
            return Err(ErrorPayload::new(
                ErrorCode::ErrNotFound,
                "Schedule account no longer exists",
            ));
        }
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let old = read_schedule(&tx).map_err(|_| storage_error())?;
        if old.revision != write.expected_revision {
            return Err(conflict());
        }
        let next = i64::try_from(old.revision.0)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(storage_error)?;
        let old_rules: HashMap<_, _> = old
            .rules
            .into_iter()
            .map(|r| (r.rule.id.clone(), r))
            .collect();
        let effective_from = now
            .with_second(0)
            .and_then(|t| t.with_nanosecond(0))
            .ok_or_else(storage_error)?
            + Duration::minutes(1);
        tx.execute("DELETE FROM rules", [])
            .map_err(|_| storage_error())?;
        for rule in &write.rules {
            let mut rule = rule.clone();
            rule.days.sort_unstable();
            let effective_from = old_rules
                .get(&rule.id)
                .filter(|old| old.rule == rule)
                .map_or(effective_from, |old| old.effective_from);
            let version = StoredRule {
                rule,
                effective_from,
            };
            let json = serde_json::to_string(&version.rule).map_err(|_| storage_error())?;
            tx.execute(
                "INSERT INTO rules(id,account_id,rule_json,effective_from) VALUES(?1,?2,?3,?4)",
                params![
                    version.rule.id,
                    version.rule.account_id,
                    json,
                    version.effective_from.timestamp_millis()
                ],
            )
            .map_err(|_| storage_error())?;
        }
        tx.execute("UPDATE meta SET revision=?1 WHERE id=1", [next])
            .map_err(|_| storage_error())?;
        let snapshot = read_schedule(&tx).map_err(|_| storage_error())?;
        invalidate_changed_runs(&tx, &snapshot.rules, now, "changed")
            .map_err(|_| storage_error())?;
        tx.commit().map_err(|_| storage_error())?;
        Ok(snapshot)
    }

    pub fn reconcile_accounts(
        &self,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<(), ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let snapshot = read_schedule(&tx).map_err(|_| storage_error())?;
        let removed: Vec<_> = snapshot
            .rules
            .iter()
            .filter(|r| !accounts.contains(&r.rule.account_id))
            .collect();
        if !removed.is_empty() {
            for rule in removed {
                tx.execute("DELETE FROM rules WHERE id=?1", [&rule.rule.id])
                    .map_err(|_| storage_error())?;
            }
            tx.execute("UPDATE meta SET revision=revision+1 WHERE id=1", [])
                .map_err(|_| storage_error())?;
            let rules = read_schedule(&tx).map_err(|_| storage_error())?.rules;
            invalidate_changed_runs(&tx, &rules, now, "removed").map_err(|_| storage_error())?;
        }
        tx.commit().map_err(|_| storage_error())
    }

    pub fn insert_occurrence(
        &self,
        candidate: &RunCandidate,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<Option<Run>, ErrorPayload> {
        if candidate.due_at > now
            || (!candidate.missed && now - candidate.due_at >= Duration::minutes(1))
        {
            return Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                "Occurrence is outside its scheduled minute",
            ));
        }
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let snapshot = read_schedule(&tx).map_err(|_| storage_error())?;
        if snapshot.revision != candidate.revision {
            return Err(conflict());
        }
        let version = snapshot
            .rules
            .iter()
            .find(|r| r.rule.id == candidate.rule_id)
            .filter(|r| {
                r.rule.enabled
                    && r.effective_from <= candidate.due_at
                    && accounts.contains(&r.rule.account_id)
            })
            .ok_or_else(|| {
                ErrorPayload::new(ErrorCode::ErrInvalidState, "Schedule is no longer active")
            })?;
        let id = Uuid::new_v4().to_string();
        let serialized = serde_json::to_string(version).map_err(|_| storage_error())?;
        let inserted=tx.execute("INSERT INTO runs(id,rule_id,account_id,due_at,local_date,minute,rule_version,status,reason,finished_at)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(account_id,local_date,minute) DO NOTHING",
            params![id,version.rule.id,version.rule.account_id,candidate.due_at.timestamp_millis(),candidate.local_date.to_string(),version.rule.time,serialized,
                if candidate.missed {"skipped"}else{"queued"}, if candidate.missed {Some("missed")}else{None},
                candidate.missed.then_some(now.timestamp_millis())]).map_err(|_|storage_error())?;
        let result = if inserted == 1 {
            Some(read_run(&tx, &id)?.run)
        } else {
            None
        };
        tx.commit().map_err(|_| storage_error())?;
        Ok(result)
    }

    pub fn runs_for_day(
        &self,
        date: NaiveDate,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<Vec<Run>, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection.transaction().map_err(|_| storage_error())?;
        let rules = read_schedule(&tx).map_err(|_| storage_error())?.rules;
        let runs = read_day_runs(&tx, date, accounts, now, &rules)?;
        tx.commit().map_err(|_| storage_error())?;
        Ok(runs)
    }

    pub fn retry_wakeup(
        &self,
        id: &str,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<Run, ErrorPayload> {
        validate_ops_id(id)?;
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let rules = read_schedule(&tx).map_err(|_| storage_error())?.rules;
        let record = read_run(&tx, id)?;
        if matches!(
            record.run.status,
            RunStatus::Queued | RunStatus::Checking | RunStatus::Sending | RunStatus::Verifying
        ) {
            return Err(conflict());
        }
        if !record.can_retry(&rules, accounts, now) {
            return Err(ErrorPayload::new(
                ErrorCode::ErrInvalidState,
                "Wakeup cannot be retried",
            ));
        }
        let changed=tx.execute("UPDATE runs SET retry_count=1,status='queued',reason=NULL,finished_at=NULL WHERE id=?1 AND status='failed' AND reason='preflight' AND retry_count=0 AND claim_at IS NULL AND sent_at IS NULL",[id]).map_err(|_|storage_error())?;
        if changed != 1 {
            return Err(conflict());
        }
        let run = read_run(&tx, id)?.run;
        tx.commit().map_err(|_| storage_error())?;
        Ok(run)
    }

    pub fn clear_telemetry(&self, now: DateTime<Utc>) -> Result<ClearResult, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| storage_error())?;
        let epoch: i64 = tx
            .query_row("SELECT epoch FROM meta WHERE id=1", [], |r| r.get(0))
            .map_err(|_| storage_error())?;
        let next = epoch.checked_add(1).ok_or_else(storage_error)?;
        tx.execute_batch("DELETE FROM switches; DELETE FROM requests; DELETE FROM quota_samples;")
            .map_err(|_| storage_error())?;
        tx.execute(
            "UPDATE meta SET epoch=?1,cleared_at=?2,partial_since=NULL WHERE id=1",
            params![next, now.timestamp_millis()],
        )
        .map_err(|_| storage_error())?;
        tx.commit().map_err(|_| storage_error())?;
        self.epoch.store(next as u64, Ordering::Release);
        Ok(ClearResult {
            cleared_at: now,
            epoch: Counter(next as u128),
        })
    }
}

pub(crate) fn read_switch(row: &rusqlite::Row<'_>) -> rusqlite::Result<Switch> {
    fn enum_value<T: serde::de::DeserializeOwned>(text: String) -> rusqlite::Result<T> {
        serde_json::from_value(serde_json::Value::String(text))
            .map_err(|_| rusqlite::Error::InvalidQuery)
    }
    Ok(Switch {
        id: row.get(0)?,
        at: timestamp(row.get(1)?)?,
        kind: enum_value(row.get(2)?)?,
        from_slot: row.get(3)?,
        to_slot: row.get(4)?,
        reason: enum_value(row.get(5)?)?,
        model: row.get(6)?,
        before_id: row.get(7)?,
        after_id: row.get(8)?,
    })
}

fn read_day_runs(
    connection: &Connection,
    date: NaiveDate,
    accounts: &HashSet<String>,
    now: DateTime<Utc>,
    rules: &[StoredRule],
) -> Result<Vec<Run>, ErrorPayload> {
    let sql = format!("SELECT {RUN_COLUMNS} FROM runs WHERE local_date=?1 OR (status='failed' AND reason='preflight' AND claim_at IS NULL AND retry_count=0 AND due_at<=?2 AND due_at>?3) ORDER BY due_at,id");
    let mut stmt = connection.prepare(&sql).map_err(|_| storage_error())?;
    let stored = stmt
        .query_map(
            params![
                date.to_string(),
                now.timestamp_millis(),
                (now - Duration::minutes(5)).timestamp_millis()
            ],
            decode_stored_run,
        )
        .map_err(|_| storage_error())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| storage_error())?;
    let mut runs = Vec::with_capacity(stored.len());
    for mut record in stored {
        record.run.retryable = record.can_retry(rules, accounts, now);
        if record.local_date == date || record.run.retryable {
            runs.push(record.run);
        }
    }
    Ok(runs)
}

#[derive(Clone, Debug)]
pub struct RunCandidate {
    pub revision: Counter,
    pub rule_id: String,
    pub due_at: DateTime<Utc>,
    pub local_date: NaiveDate,
    pub missed: bool,
}

pub(crate) const RUN_COLUMNS: &str = "id,rule_id,account_id,due_at,status,reason,sent_at,finished_at,local_date,rule_version,retry_count,claim_at";

pub(crate) struct StoredRun {
    pub(crate) run: Run,
    pub(crate) local_date: NaiveDate,
    pub(crate) version: StoredRule,
    pub(crate) retry_count: u8,
    pub(crate) claim_at: Option<DateTime<Utc>>,
}

impl StoredRun {
    fn can_retry(
        &self,
        rules: &[StoredRule],
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> bool {
        self.run.status == RunStatus::Failed
            && self.run.reason == Some(RunReason::Preflight)
            && self.retry_count == 0
            && self.claim_at.is_none()
            && self.run.sent_at.is_none()
            && self.run.due_at <= now
            && now - self.run.due_at < Duration::minutes(5)
            && accounts.contains(&self.run.account_id)
            && rules.iter().any(|r| r == &self.version && r.rule.enabled)
    }
}

fn decode<T: serde::de::DeserializeOwned>(text: &str) -> rusqlite::Result<T> {
    serde_json::from_str(text).map_err(|_| rusqlite::Error::InvalidQuery)
}

pub(crate) fn decode_stored_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRun> {
    let status: String = row.get(4)?;
    let reason: Option<String> = row.get(5)?;
    let local_date: String = row.get(8)?;
    let version: String = row.get(9)?;
    Ok(StoredRun {
        run: Run {
            id: row.get(0)?,
            rule_id: row.get(1)?,
            account_id: row.get(2)?,
            due_at: timestamp(row.get(3)?)?,
            status: serde_json::from_value(serde_json::Value::String(status))
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            reason: reason
                .map(|s| serde_json::from_value(serde_json::Value::String(s)))
                .transpose()
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            sent_at: row.get::<_, Option<i64>>(6)?.map(timestamp).transpose()?,
            finished_at: row.get::<_, Option<i64>>(7)?.map(timestamp).transpose()?,
            retryable: false,
        },
        local_date: local_date.parse().map_err(|_| rusqlite::Error::InvalidQuery)?,
        version: decode(&version)?,
        retry_count: row.get(10)?,
        claim_at: row.get::<_, Option<i64>>(11)?.map(timestamp).transpose()?,
    })
}

fn read_run(connection: &Connection, id: &str) -> Result<StoredRun, ErrorPayload> {
    let sql = format!("SELECT {RUN_COLUMNS} FROM runs WHERE id=?1");
    connection
        .query_row(&sql, [id], decode_stored_run)
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => {
                ErrorPayload::new(ErrorCode::ErrNotFound, "Wakeup no longer exists")
            }
            _ => storage_error(),
        })
}

fn migrate(connection: &mut Connection) -> rusqlite::Result<()> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: u32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    match version {
        0 => {
            tx.execute_batch(include_str!("ops_schema.sql"))?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        SCHEMA_VERSION => {}
        _ => return Err(rusqlite::Error::InvalidQuery),
    }
    tx.commit()
}

pub(crate) fn timestamp(value: i64) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(value).ok_or(rusqlite::Error::InvalidQuery)
}

fn read_schedule(connection: &Connection) -> rusqlite::Result<ScheduleSnapshot> {
    let revision = connection.query_row("SELECT revision FROM meta WHERE id=1", [], |r| {
        r.get::<_, i64>(0)
    })?;
    let mut stmt = connection
        .prepare("SELECT rule_json,effective_from,id,account_id FROM rules ORDER BY id")?;
    let rules = stmt
        .query_map([], |row| {
            let json: String = row.get(0)?;
            let rule: Rule =
                serde_json::from_str(&json).map_err(|_| rusqlite::Error::InvalidQuery)?;
            if rule.id != row.get::<_, String>(2)? || rule.account_id != row.get::<_, String>(3)? {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(StoredRule {
                rule,
                effective_from: timestamp(row.get(1)?)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let revision = Counter(u128::try_from(revision).map_err(|_| rusqlite::Error::InvalidQuery)?);
    ScheduleWrite {
        expected_revision: revision,
        rules: rules.iter().map(|r| r.rule.clone()).collect(),
    }
    .validate()
    .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(ScheduleSnapshot { revision, rules })
}

fn invalidate_changed_runs(
    connection: &Connection,
    rules: &[StoredRule],
    now: DateTime<Utc>,
    reason: &str,
) -> rusqlite::Result<()> {
    let mut stmt=connection.prepare("SELECT id,rule_version FROM runs WHERE claim_at IS NULL AND status IN ('queued','checking','failed')")?;
    let runs = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, version) in runs {
        let version: StoredRule =
            serde_json::from_str(&version).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if !rules.iter().any(|r| r == &version && r.rule.enabled) {
            connection.execute("UPDATE runs SET status='skipped',reason=?1,finished_at=?2 WHERE id=?3 AND claim_at IS NULL",
                params![reason,now.timestamp_millis(),id])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Barrier};

    struct TestStore(Store);
    impl std::ops::Deref for TestStore {
        type Target = Store;
        fn deref(&self) -> &Store {
            &self.0
        }
    }
    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.root());
        }
    }

    fn fixture() -> (TestStore, DateTime<Utc>, ScheduleWrite) {
        let store = TestStore(
            Store::for_test(std::env::temp_dir().join(format!("aisw-ops-{}", Uuid::new_v4())))
                .unwrap(),
        );
        let at = DateTime::parse_from_rfc3339("2026-12-17T10:00:32Z")
            .unwrap()
            .with_timezone(&Utc);
        let write = serde_json::from_value(json!({"expectedRevision":0,"rules":[{
            "id":"9f7f3e96-489c-4c9e-b12f-f7184b321a18","accountId":"cdx_test",
            "enabled":true,"days":[4],"time":"18:00"
        }]}))
        .unwrap();
        (store, at, write)
    }

    #[test]
    fn ops_store_migration_reopen_and_failure_rollback() {
        let (store, at, write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        db.save_schedule(&write, &HashSet::from(["cdx_test".into()]), at)
            .unwrap();
        drop(db);
        let db = OpsStore::open(&store).unwrap();
        let snap = db.schedule_snapshot().unwrap();
        assert_eq!(snap.revision, Counter(1));
        assert_eq!(snap.rules[0].rule, write.rules[0]);
        drop(db);

        let (broken, _, _) = fixture();
        let c = Connection::open(broken.ops_db_path()).unwrap();
        c.execute_batch("CREATE TABLE rules(legacy TEXT); INSERT INTO rules VALUES('keep');")
            .unwrap();
        drop(c);
        assert!(OpsStore::open(&broken).is_err());
        let c = Connection::open(broken.ops_db_path()).unwrap();
        assert_eq!(
            c.query_row("SELECT legacy FROM rules", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        assert_eq!(
            c.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            c.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='meta'",
                [],
                |r| r.get::<_, u32>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn interruption_only_finishes_unclaimed_runs() {
        let (store, at, write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        db.save_schedule(&write, &HashSet::from(["cdx_test".into()]), at).unwrap();
        let conn = db.connection().unwrap();
        for (id, status, claim) in [("queued", "queued", None), ("checking", "checking", None),
            ("sending", "sending", Some(at.timestamp_millis())), ("verifying", "verifying", Some(at.timestamp_millis()))] {
            conn.execute("INSERT INTO runs(id,rule_id,account_id,due_at,local_date,minute,rule_version,status,claim_at) VALUES(?1,'rule','cdx_test',?2,'2026-12-17',?1,'{}',?3,?4)",
                params![id, at.timestamp_millis(), status, claim]).unwrap();
        }
        drop(conn);
        assert_eq!(db.interrupt_unclaimed(at).unwrap(), 2);
        assert_eq!(db.interrupt_unclaimed(at).unwrap(), 0);
        let conn = db.connection().unwrap();
        for id in ["queued", "checking"] {
            let (status, reason, finished): (String, String, i64) = conn.query_row("SELECT status,reason,finished_at FROM runs WHERE id=?1", [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!((status.as_str(),reason.as_str(),finished),("skipped","interrupted",at.timestamp_millis()));
        }
        for id in ["sending", "verifying"] {
            assert_eq!(conn.query_row("SELECT status FROM runs WHERE id=?1", [id], |r| r.get::<_,String>(0)).unwrap(), id);
        }
    }

    #[test]
    fn ops_store_schedule_cas_and_effective_from() {
        let (store, at, write) = fixture();
        let db = Arc::new(OpsStore::open(&store).unwrap());
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let (db, barrier, write) = (Arc::clone(&db), Arc::clone(&barrier), write.clone());
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                db.save_schedule(&write, &HashSet::from(["cdx_test".into()]), at)
            }));
        }
        barrier.wait();
        let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| r
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.code == ErrorCode::ErrConflict))
                .count(),
            1
        );
        let snap = db.schedule_snapshot().unwrap();
        assert_eq!(
            snap.rules[0].effective_from,
            at.with_second(0).unwrap() + chrono::Duration::minutes(1)
        );
        let mut same = write.clone();
        same.expected_revision = Counter(1);
        db.save_schedule(
            &same,
            &HashSet::from(["cdx_test".into()]),
            at + chrono::Duration::hours(1),
        )
        .unwrap();
        assert_eq!(
            db.schedule_snapshot().unwrap().rules[0].effective_from,
            snap.rules[0].effective_from
        );
        same.expected_revision = Counter(2);
        same.rules[0].enabled = false;
        db.save_schedule(
            &same,
            &HashSet::from(["cdx_test".into()]),
            at + chrono::Duration::hours(1),
        )
        .unwrap();
        assert!(
            db.schedule_snapshot().unwrap().rules[0].effective_from > snap.rules[0].effective_from
        );
    }

    #[test]
    fn ops_store_clear_preserves_schedule_and_advances_epoch() {
        let (store, at, write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        db.save_schedule(&write, &HashSet::from(["cdx_test".into()]), at)
            .unwrap();
        assert_eq!(db.epoch(), 0);
        let cleared = db.clear_telemetry(at).unwrap();
        assert_eq!(cleared.epoch, Counter(1));
        assert_eq!(db.epoch(), 1);
        assert_eq!(db.schedule_snapshot().unwrap().rules.len(), 1);
        drop(db);
        assert_eq!(OpsStore::open(&store).unwrap().epoch(), 1);
    }

    fn scheduled_run(
        db: &OpsStore,
        write: &ScheduleWrite,
        at: DateTime<Utc>,
    ) -> (RunCandidate, Run) {
        let accounts = HashSet::from(["cdx_test".into()]);
        db.save_schedule(write, &accounts, at).unwrap();
        let due_at = at.date_naive().and_hms_opt(23, 59, 0).unwrap().and_utc();
        let candidate = RunCandidate {
            revision: Counter(1),
            rule_id: write.rules[0].id.clone(),
            due_at,
            local_date: at.date_naive(),
            missed: false,
        };
        let run = db
            .insert_occurrence(&candidate, &accounts, due_at + Duration::seconds(10))
            .unwrap()
            .unwrap();
        (candidate, run)
    }

    #[test]
    fn ops_store_unique_occurrence_and_invalidate_old_rule_or_removed_slot() {
        let (store, at, mut write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        write.rules[0].time = "23:59".into();
        let (candidate, run) = scheduled_run(&db, &write, at);
        let accounts = HashSet::from(["cdx_test".into()]);
        assert!(db
            .insert_occurrence(
                &candidate,
                &accounts,
                candidate.due_at + Duration::seconds(11)
            )
            .unwrap()
            .is_none());
        write.expected_revision = Counter(1);
        write.rules[0].enabled = false;
        db.save_schedule(&write, &accounts, at + Duration::minutes(1))
            .unwrap();
        let record = read_run(&db.connection().unwrap(), &run.id).unwrap();
        assert_eq!(record.run.status, RunStatus::Skipped);
        assert_eq!(record.run.reason, Some(RunReason::Changed));
        assert!(record.claim_at.is_none());
        assert_eq!(
            db.insert_occurrence(&candidate, &accounts, candidate.due_at)
                .unwrap_err()
                .code,
            ErrorCode::ErrConflict
        );
        db.reconcile_accounts(&HashSet::new(), at).unwrap();
        let snapshot = db.schedule_snapshot().unwrap();
        assert_eq!(snapshot.revision, Counter(3));
        assert!(snapshot.rules.is_empty());
    }

    #[test]
    fn ops_store_retry_crosses_midnight_once_and_expires_at_five_minutes() {
        let (store, at, mut write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        write.rules[0].time = "23:59".into();
        let (candidate, run) = scheduled_run(&db, &write, at);
        let accounts = HashSet::from(["cdx_test".into()]);
        db.connection()
            .unwrap()
            .execute(
                "UPDATE runs SET status='failed',reason='preflight' WHERE id=?1",
                [&run.id],
            )
            .unwrap();
        let tomorrow = at.date_naive().succ_opt().unwrap();
        let before = candidate.due_at + Duration::minutes(5) - Duration::milliseconds(1);
        let rows = db.runs_for_day(tomorrow, &accounts, before).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].retryable);
        assert!(db
            .runs_for_day(tomorrow, &accounts, candidate.due_at + Duration::minutes(5))
            .unwrap()
            .is_empty());
        assert_eq!(
            db.retry_wakeup(&run.id, &accounts, candidate.due_at + Duration::minutes(5))
                .unwrap_err()
                .code,
            ErrorCode::ErrInvalidState
        );
        assert_eq!(
            db.retry_wakeup(&run.id, &accounts, before).unwrap().status,
            RunStatus::Queued
        );
        assert_eq!(
            db.retry_wakeup(&run.id, &accounts, before)
                .unwrap_err()
                .code,
            ErrorCode::ErrConflict
        );
        db.connection()
            .unwrap()
            .execute(
                "UPDATE runs SET status='failed',reason='preflight' WHERE id=?1",
                [&run.id],
            )
            .unwrap();
        assert_eq!(
            db.retry_wakeup(&run.id, &accounts, before)
                .unwrap_err()
                .code,
            ErrorCode::ErrInvalidState
        );
        assert!(db
            .runs_for_day(tomorrow, &accounts, before)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn ops_store_clear_cascades_telemetry_but_keeps_run_deduplication() {
        let (store, at, mut write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        write.rules[0].time = "23:59".into();
        let (candidate, run) = scheduled_run(&db, &write, at);
        db.connection().unwrap().execute_batch("INSERT INTO requests VALUES('r',0,0,1,NULL,'unknown','success','cdx_test',NULL,1,1);
            INSERT INTO attempts VALUES('r',1,'cdx_test',0,1,200,'success','10','0','1',1);
            INSERT INTO switches VALUES('s',1,'session','a','cdx_test','observed','unknown',NULL,'r');
            INSERT INTO quota_samples VALUES('cdx_test',1,'{}','{}');").unwrap();
        db.clear_telemetry(at).unwrap();
        for table in ["requests", "attempts", "switches", "quota_samples"] {
            assert_eq!(
                db.connection()
                    .unwrap()
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        assert_eq!(
            read_run(&db.connection().unwrap(), &run.id).unwrap().run.id,
            run.id
        );
        assert!(db
            .insert_occurrence(
                &candidate,
                &HashSet::from(["cdx_test".into()]),
                candidate.due_at
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn ops_store_unknown_schema_and_locked_database_fail_without_reset() {
        let (store, at, write) = fixture();
        let db = OpsStore::open(&store).unwrap();
        let other = Connection::open(store.ops_db_path()).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let error = db
            .save_schedule(&write, &HashSet::from(["cdx_test".into()]), at)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ErrInvalidState);
        assert!(!error
            .message
            .contains(&store.root().to_string_lossy().to_string()));
        other
            .execute_batch("ROLLBACK; PRAGMA user_version=99;")
            .unwrap();
        drop(db);
        drop(other);
        assert!(OpsStore::open(&store).is_err());
        let c = Connection::open(store.ops_db_path()).unwrap();
        assert_eq!(
            c.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            99
        );
    }

    #[test]
    fn ops_store_today_reads_bounded_switches_success_and_quota_in_one_snapshot() {
        let (store, at, _) = fixture();
        let db = OpsStore::open(&store).unwrap();
        let from = at.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc();
        let to = from + Duration::days(1);
        {
            let connection = db.connection().unwrap();
            connection.execute("INSERT INTO requests VALUES('r',0,?1,?2,NULL,'unknown','success','cdx_test',NULL,100,1)",params![(at-Duration::seconds(1)).timestamp_millis(),at.timestamp_millis()]).unwrap();
            connection.execute("INSERT INTO attempts VALUES('r',1,'cdx_test',?1,?2,200,'success','10','5','3',1)",params![(at-Duration::seconds(1)).timestamp_millis(),at.timestamp_millis()]).unwrap();
            for i in 0..55 {
                connection.execute("INSERT INTO switches VALUES(?1,?2,'serving','cdx_a','cdx_test','quota_threshold',NULL,NULL,NULL)",params![Uuid::new_v4().to_string(),(from+Duration::seconds(i)).timestamp_millis()]).unwrap();
            }
            connection.execute("INSERT INTO switches VALUES(?1,?2,'serving','cdx_a','cdx_test','quota_threshold',NULL,NULL,NULL)",params![Uuid::new_v4().to_string(),to.timestamp_millis()]).unwrap();
            connection
                .execute(
                    "INSERT INTO quota_samples VALUES('cdx_test',?1,'{}','{}')",
                    [(at - Duration::minutes(1)).timestamp_millis()],
                )
                .unwrap();
            connection
                .execute(
                    "UPDATE meta SET partial_since=?1 WHERE id=1",
                    [from.timestamp_millis()],
                )
                .unwrap();
        }
        let data = db
            .today_data(
                at.date_naive(),
                from,
                to,
                &HashSet::from(["cdx_test".into()]),
                at,
            )
            .unwrap();
        assert_eq!(data.recent.len(), 50);
        assert_eq!(data.recent[0].at, from + Duration::seconds(54));
        assert_eq!(data.recent[0].reason, SwitchReason::QuotaThreshold);
        assert_eq!(data.last_success_at, Some(at));
        assert_eq!(data.quota_observed["cdx_test"], at - Duration::minutes(1));
        assert_eq!(data.storage, StorageState::Partial);
    }
}
