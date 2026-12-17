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
        let ids=tx.prepare("SELECT id FROM runs WHERE local_date=?1 AND status IN ('failed','unconfirmed') ORDER BY due_at,id").map_err(|_|storage_error())?
            .query_map([date.to_string()],|row|row.get::<_,String>(0)).map_err(|_|storage_error())?
            .collect::<rusqlite::Result<Vec<_>>>().map_err(|_|storage_error())?;
        let runs = ids
            .into_iter()
            .map(|id| {
                let mut record = read_run(&tx, &id)?;
                record.run.retryable = record.can_retry(&schedule.rules, accounts, now);
                Ok(record.run)
            })
            .collect::<Result<Vec<_>, ErrorPayload>>()?;
        tx.commit().map_err(|_| storage_error())?;
        Ok(runs)
    }
}
