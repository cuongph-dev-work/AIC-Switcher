use super::{OpsStore, TelemetryWriteError};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, TransactionBehavior};

fn prune(connection: &Connection, now: DateTime<Utc>) -> Result<(), TelemetryWriteError> {
    let cutoff = now
        .checked_sub_signed(Duration::days(30))
        .ok_or(TelemetryWriteError::Unavailable)?
        .timestamp_millis();
    connection.execute("DELETE FROM switches WHERE at<?1", [cutoff])?;
    connection.execute("DELETE FROM requests WHERE ended_at<?1", [cutoff])?;
    connection.execute("DELETE FROM quota_samples WHERE observed_at<?1", [cutoff])?;
    connection.execute("DELETE FROM runs WHERE due_at<?1 AND status IN ('confirmed','skipped','failed','unconfirmed')",[cutoff])?;
    Ok(())
}

impl OpsStore {
    pub fn begin_telemetry_session(&self, now: DateTime<Utc>) -> Result<(), TelemetryWriteError> {
        let mut connection = self
            .connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE meta SET partial_since=CASE WHEN app_running=1 THEN COALESCE(partial_since,?1) ELSE partial_since END,app_running=1 WHERE id=1",[now.timestamp_millis()])?;
        prune(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    pub fn prune_telemetry(&self, now: DateTime<Utc>) -> Result<(), TelemetryWriteError> {
        let mut connection = self
            .connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn finish_telemetry_session(&self) -> Result<(), TelemetryWriteError> {
        self.connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?
            .execute("UPDATE meta SET app_running=0 WHERE id=1", [])?;
        Ok(())
    }

    pub fn finish_telemetry_session_before(
        &self,
        deadline: std::time::Instant,
    ) -> Result<(), TelemetryWriteError> {
        let mut connection = self
            .connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if std::time::Instant::now() >= deadline {
            return Err(TelemetryWriteError::Unavailable);
        }
        tx.execute("UPDATE meta SET app_running=0 WHERE id=1", [])?;
        if std::time::Instant::now() >= deadline {
            return Err(TelemetryWriteError::Unavailable);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_telemetry_partial_for_epoch(
        &self,
        epoch: u64,
        now: DateTime<Utc>,
    ) -> Result<(), TelemetryWriteError> {
        let epoch = i64::try_from(epoch).map_err(|_| TelemetryWriteError::Unavailable)?;
        self.connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?
            .execute(
                "UPDATE meta SET partial_since=COALESCE(partial_since,?1) WHERE id=1 AND epoch=?2",
                params![now.timestamp_millis(), epoch],
            )?;
        Ok(())
    }
}
