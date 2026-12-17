use super::OpsStore;
use crate::models::ops::{validate_ops_id, Switch, SwitchKind, SwitchReason};
use crate::models::{validate_account_id, QuotaWindow};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{
    params, Connection, ErrorCode as SqliteCode, OptionalExtension, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Success,
    Error,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Success,
    Network,
    Http,
    Aborted,
}

#[derive(Clone)]
pub struct AttemptFinal {
    pub ordinal: u32,
    pub account_id: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub http_status: Option<u16>,
    pub outcome: AttemptOutcome,
    pub input: Option<u64>,
    pub cached: Option<u64>,
    pub output: Option<u64>,
    pub complete: bool,
}

#[derive(Clone)]
pub struct RequestFinal {
    // This hint is consumed while deriving a switch, and is never stored on a request row.
    pub routing_reason: Option<SwitchReason>,
    pub id: String,
    pub epoch: u64,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub session_tag: Option<String>,
    pub model: String,
    pub status: RequestStatus,
    pub final_slot: Option<String>,
    pub ttft_ms: Option<u64>,
    pub duration_ms: u64,
    pub attempts: Vec<AttemptFinal>,
}

#[derive(Clone)]
pub struct QuotaSample {
    pub account_id: String,
    pub observed_at: DateTime<Utc>,
    pub five_hour: QuotaWindow,
    pub weekly: QuotaWindow,
}

#[derive(Clone)]
pub enum TelemetryRecord {
    Request(RequestFinal),
    Serving { epoch: u64, event: Switch },
    Quota { epoch: u64, sample: QuotaSample },
}

impl TelemetryRecord {
    pub fn epoch(&self) -> u64 {
        match self {
            Self::Request(r) => r.epoch,
            Self::Serving { epoch, .. } | Self::Quota { epoch, .. } => *epoch,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryWriteError {
    Busy,
    Unavailable,
}

impl From<rusqlite::Error> for TelemetryWriteError {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::SqliteFailure(code, _)
                if matches!(
                    code.code,
                    SqliteCode::DatabaseBusy | SqliteCode::DatabaseLocked
                ) =>
            {
                Self::Busy
            }
            _ => Self::Unavailable,
        }
    }
}

pub(crate) fn valid_session_tag(tag: &str) -> bool {
    tag.len() == 64
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn valid_model_code(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./:+-".contains(&byte))
}

impl RequestFinal {
    fn normalized(&self, registry: &HashSet<String>) -> Self {
        let mut result = self.clone();
        if !registry.contains(&result.model) || !valid_model_code(&result.model) {
            result.model = "unknown".into();
        }
        result.session_tag = result
            .session_tag
            .filter(|tag| valid_session_tag(tag) && result.model != "unknown");
        for attempt in &mut result.attempts {
            if !attempt.complete {
                attempt.input = None;
                attempt.cached = None;
                attempt.output = None;
            }
            if attempt
                .input
                .zip(attempt.cached)
                .is_some_and(|(input, cached)| cached > input)
            {
                attempt.cached = None;
            }
        }
        result
    }

    fn validate(&self) -> Result<(), TelemetryWriteError> {
        let invalid = || TelemetryWriteError::Unavailable;
        validate_ops_id(&self.id).map_err(|_| invalid())?;
        if i64::try_from(self.duration_ms).is_err()
            || self.ttft_ms.is_some_and(|ms| i64::try_from(ms).is_err())
        {
            return Err(invalid());
        }
        if let Some(slot) = &self.final_slot {
            validate_account_id(slot).map_err(|_| invalid())?;
            if self
                .attempts
                .last()
                .is_none_or(|attempt| &attempt.account_id != slot)
            {
                return Err(invalid());
            }
        }
        if self.status == RequestStatus::Success
            && (self.final_slot.is_none()
                || self
                    .attempts
                    .last()
                    .is_none_or(|a| a.outcome != AttemptOutcome::Success))
        {
            return Err(invalid());
        }
        for (index, attempt) in self.attempts.iter().enumerate() {
            validate_account_id(&attempt.account_id).map_err(|_| invalid())?;
            if attempt.ordinal as usize != index + 1
                || attempt
                    .http_status
                    .is_some_and(|status| !(100..=599).contains(&status))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

fn word<T: Serialize>(value: T) -> rusqlite::Result<String> {
    match serde_json::to_value(value).map_err(|_| rusqlite::Error::InvalidQuery)? {
        serde_json::Value::String(word) => Ok(word),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn insert_request(connection: &Connection, record: &RequestFinal) -> rusqlite::Result<usize> {
    let inserted=connection.execute("INSERT INTO requests(id,epoch,started_at,ended_at,session_tag,model,status,final_slot,ttft_ms,duration_ms,attempt_count)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(id) DO NOTHING",
        params![record.id,i64::try_from(record.epoch).map_err(|_|rusqlite::Error::InvalidQuery)?,record.started_at.timestamp_millis(),record.ended_at.timestamp_millis(),record.session_tag,record.model,word(record.status)?,record.final_slot,record.ttft_ms.map(|v|v as i64),record.duration_ms as i64,record.attempts.len() as i64])?;
    if inserted == 0 {
        return Ok(0);
    }
    for attempt in &record.attempts {
        connection.execute("INSERT INTO attempts(request_id,ordinal,account_id,started_at,ended_at,http_status,outcome,input,cached,output,complete)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![record.id,attempt.ordinal,attempt.account_id,attempt.started_at.timestamp_millis(),attempt.ended_at.timestamp_millis(),attempt.http_status,word(attempt.outcome)?,attempt.input.map(|v|v.to_string()),attempt.cached.map(|v|v.to_string()),attempt.output.map(|v|v.to_string()),attempt.complete])?;
    }
    insert_session_switch(connection, record)?;
    Ok(inserted)
}

fn insert_session_switch(connection: &Connection, request: &RequestFinal) -> rusqlite::Result<()> {
    let Some(tag) = request.session_tag.as_deref() else {
        return Ok(());
    };
    if request.status != RequestStatus::Success || request.model == "unknown" {
        return Ok(());
    }
    let cutoff = request
        .started_at
        .checked_sub_signed(Duration::minutes(30))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
        .timestamp_millis();
    let before:Option<(String,i64,i64,String,Option<String>)>=connection.query_row("SELECT id,epoch,ended_at,status,final_slot FROM requests WHERE session_tag=?1 AND model=?2 AND id<>?3 AND ended_at>=?4 ORDER BY ended_at DESC,id DESC LIMIT 1",params![tag,request.model,request.id,cutoff],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let Some((id, epoch, ended, status, slot)) = before else {
        return Ok(());
    };
    if status != "success"
        || u64::try_from(epoch).ok() != Some(request.epoch)
        || slot.is_none()
        || request.final_slot.is_none()
        || slot == request.final_slot
        || ended > request.started_at.timestamp_millis()
    {
        return Ok(());
    }
    let reason = request
        .attempts
        .windows(2)
        .rev()
        .find(|pair| {
            pair[0].account_id != pair[1].account_id
                && Some(&pair[1].account_id) == request.final_slot.as_ref()
        })
        .map(|pair| match pair[0].http_status {
            Some(401 | 403) => SwitchReason::Auth401,
            Some(429) => SwitchReason::RateLimit429,
            Some(500..=599) => SwitchReason::Upstream5xx,
            _ if pair[0].outcome == AttemptOutcome::Network => SwitchReason::NetworkError,
            _ => SwitchReason::Observed,
        })
        .filter(|reason| *reason != SwitchReason::Observed)
        .or(request.routing_reason)
        .unwrap_or(SwitchReason::Observed);
    connection.execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'session',?3,?4,?5,?6,?7,?8)",params![uuid::Uuid::new_v4().to_string(),request.ended_at.timestamp_millis(),slot,request.final_slot,word(reason)?,request.model,id,request.id])?;
    Ok(())
}

fn normalized_window(window: &QuotaWindow, label: &str) -> QuotaWindow {
    QuotaWindow {
        label: label.into(),
        remaining_pct: window
            .remaining_pct
            .filter(|pct| pct.is_finite() && (0.0..=100.0).contains(pct)),
        reset_at: window
            .reset_at
            .as_deref()
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            .map(|at| at.with_timezone(&Utc).to_rfc3339()),
    }
}

impl OpsStore {
    /// Epoch comparison and insertion share the same writer transaction as clearing.
    pub fn commit_telemetry(
        &self,
        records: &[TelemetryRecord],
        registry: &HashSet<String>,
    ) -> Result<usize, TelemetryWriteError> {
        if records.len() > 100 {
            return Err(TelemetryWriteError::Unavailable);
        }
        let mut connection = self
            .connection()
            .map_err(|_| TelemetryWriteError::Unavailable)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch = tx.query_row("SELECT epoch FROM meta WHERE id=1", [], |row| {
            row.get::<_, i64>(0)
        })?;
        let epoch = u64::try_from(epoch).map_err(|_| TelemetryWriteError::Unavailable)?;
        let mut inserted = 0;
        for record in records {
            if record.epoch() != epoch {
                continue;
            }
            match record {
                TelemetryRecord::Request(request) => {
                    let request = request.normalized(registry);
                    request.validate()?;
                    inserted += insert_request(&tx, &request)?;
                }
                TelemetryRecord::Serving { event, .. } => {
                    validate_ops_id(&event.id).map_err(|_| TelemetryWriteError::Unavailable)?;
                    for account in [&event.from_slot, &event.to_slot].into_iter().flatten() {
                        validate_account_id(account)
                            .map_err(|_| TelemetryWriteError::Unavailable)?;
                    }
                    if event.kind != SwitchKind::Serving
                        || event.reason == SwitchReason::Observed
                        || event.before_id.is_some()
                        || event.after_id.is_some()
                        || event.model.is_some()
                    {
                        return Err(TelemetryWriteError::Unavailable);
                    }
                    inserted+=tx.execute("INSERT INTO switches(id,at,kind,from_slot,to_slot,reason,model,before_id,after_id) VALUES(?1,?2,'serving',?3,?4,?5,NULL,NULL,NULL) ON CONFLICT(id) DO NOTHING",
                        params![event.id,event.at.timestamp_millis(),event.from_slot,event.to_slot,word(event.reason)?])?;
                }
                TelemetryRecord::Quota { sample, .. } => {
                    validate_account_id(&sample.account_id)
                        .map_err(|_| TelemetryWriteError::Unavailable)?;
                    let five =
                        serde_json::to_string(&normalized_window(&sample.five_hour, "5-hour"))
                            .map_err(|_| TelemetryWriteError::Unavailable)?;
                    let weekly =
                        serde_json::to_string(&normalized_window(&sample.weekly, "Weekly"))
                            .map_err(|_| TelemetryWriteError::Unavailable)?;
                    inserted+=tx.execute("INSERT INTO quota_samples(account_id,observed_at,five_hour,weekly) VALUES(?1,?2,?3,?4) ON CONFLICT(account_id,observed_at) DO NOTHING",params![sample.account_id,sample.observed_at.timestamp_millis(),five,weekly])?;
                }
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    #[cfg(test)]
    pub(crate) fn mark_telemetry_partial(&self, now: DateTime<Utc>) -> Result<(), TelemetryWriteError> {
        self.mark_telemetry_partial_for_epoch(self.epoch(), now)
    }
}
