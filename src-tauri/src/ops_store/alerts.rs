use super::*;

impl OpsStore {
    pub(crate) fn alert_runs(
        &self,
        date: NaiveDate,
        accounts: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<Vec<Run>, ErrorPayload> {
        let mut connection = self.connection()?;
        let tx = connection.transaction().map_err(|_| storage_error())?;
        let schedule = read_schedule(&tx).map_err(|_| storage_error())?;
        let sql = format!("SELECT {RUN_COLUMNS} FROM runs WHERE local_date=?1 AND status IN ('failed','unconfirmed') ORDER BY due_at,id");
        let stored = tx
            .prepare(&sql)
            .map_err(|_| storage_error())?
            .query_map([date.to_string()], decode_stored_run)
            .map_err(|_| storage_error())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| storage_error())?;
        let runs = stored
            .into_iter()
            .map(|mut record| {
                record.run.retryable = record.can_retry(&schedule.rules, accounts, now);
                record.run
            })
            .collect();
        tx.commit().map_err(|_| storage_error())?;
        Ok(runs)
    }
}
