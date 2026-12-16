use super::*;
use crate::models::ErrorCode;
use rusqlite::{Connection, OptionalExtension};

fn linked_request(
    connection: &Connection,
    id: Option<&str>,
) -> rusqlite::Result<Option<RequestFinal>> {
    let Some(id) = id else {
        return Ok(None);
    };
    let Some(mut request) = connection.query_row("SELECT id,epoch,started_at,ended_at,session_tag,model,status,final_slot,ttft_ms,duration_ms FROM requests WHERE id=?1",[id],read_request).optional()? else {return Ok(None);};
    let mut stmt=connection.prepare("SELECT request_id,ordinal,account_id,started_at,ended_at,http_status,outcome,input,cached,output,complete FROM attempts WHERE request_id=?1 ORDER BY ordinal")?;
    request.attempts = stmt
        .query_map([id], read_attempt)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(request))
}

fn reliable_pair(
    connection: &Connection,
    event: &Switch,
    before: &RequestFinal,
    after: &RequestFinal,
) -> rusqlite::Result<bool> {
    let trusted = before
        .session_tag
        .as_deref()
        .is_some_and(crate::ops_store::valid_session_tag);
    if !trusted
        || before.session_tag != after.session_tag
        || before.id == after.id
        || before.model == "unknown"
        || before.model != after.model
        || event.model.as_ref() != Some(&before.model)
        || before.epoch != after.epoch
        || before.status != RequestStatus::Success
        || after.status != RequestStatus::Success
        || before.final_slot.is_none()
        || after.final_slot.is_none()
        || before.final_slot == after.final_slot
        || before.final_slot != event.from_slot
        || after.final_slot != event.to_slot
        || before.started_at > before.ended_at
        || after.started_at > after.ended_at
        || before.ended_at > after.started_at
        || after.started_at - before.ended_at > Duration::minutes(30)
        || [before, after].iter().any(|r| {
            r.attempts.last().is_none_or(|a| {
                a.outcome != AttemptOutcome::Success || Some(&a.account_id) != r.final_slot.as_ref()
            })
        })
    {
        return Ok(false);
    }
    // Reject links across a retained request or overlap, even if the stored event is malformed.
    let interrupted: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE session_tag=?1 AND model=?2 AND id<>?3 AND id<>?4 AND started_at<?5 AND ended_at>?6)",params![before.session_tag,before.model,before.id,after.id,after.ended_at.timestamp_millis(),before.started_at.timestamp_millis()],|row|row.get(0))?;
    Ok(!interrupted)
}

fn sample(connection: &Connection, request: &RequestFinal) -> rusqlite::Result<Sample> {
    let last = request
        .attempts
        .last()
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let input = last.input.filter(|_| last.complete);
    let pair = input
        .zip(last.cached)
        .filter(|(i, c)| last.complete && c <= i);
    let earliest = request
        .ended_at
        .checked_sub_signed(Duration::minutes(5))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    let quota: Option<(i64,String,String)> = connection.query_row("SELECT observed_at,five_hour,weekly FROM quota_samples WHERE account_id=?1 AND observed_at<=?2 AND observed_at>=?3 ORDER BY observed_at DESC LIMIT 1",params![last.account_id,request.ended_at.timestamp_millis(),earliest.timestamp_millis()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
    let (five_hour, weekly, observed_at) = match quota {
        Some((at, five, weekly)) => (
            Some(serde_json::from_str(&five).map_err(|_| rusqlite::Error::InvalidQuery)?),
            Some(serde_json::from_str(&weekly).map_err(|_| rusqlite::Error::InvalidQuery)?),
            Some(timestamp(at)?),
        ),
        None => (None, None, None),
    };
    Ok(Sample {
        at: request.ended_at,
        account_id: last.account_id.clone(),
        input: input.map(|v| Counter(v as u128)),
        cached: pair.map(|(_, c)| Counter(c as u128)),
        uncached: pair.map(|(i, c)| Counter((i - c) as u128)),
        hit_pct: pair
            .filter(|(i, _)| *i > 0)
            .map(|(i, c)| 100.0 * c as f64 / i as f64),
        ttft_ms: request.ttft_ms.map(|v| Counter(v as u128)),
        duration_ms: Counter(request.duration_ms as u128),
        five_hour,
        weekly,
        observed_at,
    })
}

pub fn get_switch_detail(db: &OpsStore, query: &SwitchQuery) -> Result<SwitchDetail, ErrorPayload> {
    validate_ops_id(&query.switch_id)?;
    let mut connection = db.connection()?;
    let tx = connection.transaction().map_err(|_| storage_error())?;
    let event=tx.query_row("SELECT id,at,kind,from_slot,to_slot,reason,model,before_id,after_id FROM switches WHERE id=?1",[&query.switch_id],read_switch).optional().map_err(|_|storage_error())?.ok_or_else(||ErrorPayload::new(ErrorCode::ErrNotFound,"Switch is no longer available"))?;
    let mut detail = SwitchDetail {
        event,
        before: None,
        after: None,
        delta_uncached: None,
        delta_hit_pp: None,
        reason: None,
    };
    if detail.event.kind == SwitchKind::Serving {
        detail.reason = Some(MissingSampleReason::ServingOnly);
        return Ok(detail);
    }
    let before =
        linked_request(&tx, detail.event.before_id.as_deref()).map_err(|_| storage_error())?;
    let after =
        linked_request(&tx, detail.event.after_id.as_deref()).map_err(|_| storage_error())?;
    if let (Some(before), Some(after)) = (before, after) {
        if reliable_pair(&tx, &detail.event, &before, &after).map_err(|_| storage_error())? {
            let before = sample(&tx, &before).map_err(|_| storage_error())?;
            let after = sample(&tx, &after).map_err(|_| storage_error())?;
            detail.delta_uncached = after
                .uncached
                .zip(before.uncached)
                .map(|(a, b)| SignedCounter(a.0 as i128 - b.0 as i128));
            detail.delta_hit_pp = after.hit_pct.zip(before.hit_pct).map(|(a, b)| a - b);
            if detail.delta_uncached.is_none() || detail.delta_hit_pp.is_none() {
                detail.reason = Some(MissingSampleReason::MissingUsage);
            }
            detail.before = Some(before);
            detail.after = Some(after);
        }
    }
    if detail.before.is_none() {
        detail.reason = Some(MissingSampleReason::MissingSample);
    }
    tx.commit().map_err(|_| storage_error())?;
    Ok(detail)
}
