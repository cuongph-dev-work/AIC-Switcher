mod detail;
pub use detail::get_switch_detail;

use crate::models::ops::*;
use crate::models::ErrorPayload;
use crate::ops_store::{
    read_switch, storage_error, timestamp, AttemptFinal, AttemptOutcome, OpsStore, RequestFinal,
    RequestStatus,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::params;
use std::collections::{BTreeSet, HashMap};

fn decode_word<T: serde::de::DeserializeOwned>(word: String) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(word))
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

fn token(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<String>>(index)?
        .map(|s| s.parse().map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()
}

fn read_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<RequestFinal> {
    Ok(RequestFinal {
        routing_reason: None,
        id: row.get(0)?,
        epoch: row.get::<_, i64>(1)? as u64,
        started_at: timestamp(row.get(2)?)?,
        ended_at: timestamp(row.get(3)?)?,
        session_tag: row.get(4)?,
        model: row.get(5)?,
        status: decode_word(row.get(6)?)?,
        final_slot: row.get(7)?,
        ttft_ms: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        duration_ms: row.get::<_, i64>(9)? as u64,
        attempts: Vec::new(),
    })
}

fn read_attempt(row: &rusqlite::Row<'_>) -> rusqlite::Result<AttemptFinal> {
    Ok(AttemptFinal {
        ordinal: row.get(1)?,
        account_id: row.get(2)?,
        started_at: timestamp(row.get(3)?)?,
        ended_at: timestamp(row.get(4)?)?,
        http_status: row.get(5)?,
        outcome: decode_word(row.get(6)?)?,
        input: token(row, 7)?,
        cached: token(row, 8)?,
        output: token(row, 9)?,
        complete: row.get(10)?,
    })
}

// Both bounds round upward because the stored instants have millisecond precision.
fn ceil_millis(at: DateTime<Utc>) -> i64 {
    at.timestamp_millis() + i64::from(!at.timestamp_subsec_nanos().is_multiple_of(1_000_000))
}

struct Snapshot {
    requests: Vec<RequestFinal>,
    switches: Vec<Switch>,
    storage: StorageState,
}

fn read_snapshot(db: &OpsStore, query: &UsageQuery) -> Result<Snapshot, ErrorPayload> {
    query.validate()?;
    let mut connection = db.connection()?;
    let tx = connection.transaction().map_err(|_| storage_error())?;
    if let Some(model) = query.model.as_deref().filter(|model| *model != "unknown") {
        let observed: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM requests WHERE model=?1)",
                [model],
                |row| row.get(0),
            )
            .map_err(|_| storage_error())?;
        if !observed {
            return Err(ops_validation("Unknown usage model"));
        }
    }
    let filter = "r.ended_at>=?1 AND r.ended_at<?2 AND (?3 IS NULL OR EXISTS(SELECT 1 FROM attempts a WHERE a.request_id=r.id AND a.account_id=?3)) AND (?4 IS NULL OR r.model=?4)";
    let mut requests = {
        let mut stmt = tx.prepare(&format!("SELECT r.id,r.epoch,r.started_at,r.ended_at,r.session_tag,r.model,r.status,r.final_slot,r.ttft_ms,r.duration_ms FROM requests r WHERE {filter} ORDER BY r.ended_at,r.id")).map_err(|_|storage_error())?;
        let rows = stmt
            .query_map(
                params![
                    ceil_millis(query.from),
                    ceil_millis(query.to),
                    query.account_id,
                    query.model
                ],
                read_request,
            )
            .map_err(|_| storage_error())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| storage_error())?
    };
    let indices: HashMap<_, _> = requests
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.clone(), i))
        .collect();
    {
        let mut stmt = tx.prepare(&format!("SELECT a.request_id,a.ordinal,a.account_id,a.started_at,a.ended_at,a.http_status,a.outcome,a.input,a.cached,a.output,a.complete FROM attempts a JOIN requests r ON r.id=a.request_id WHERE {filter} ORDER BY a.request_id,a.ordinal")).map_err(|_|storage_error())?;
        let rows = stmt
            .query_map(
                params![
                    ceil_millis(query.from),
                    ceil_millis(query.to),
                    query.account_id,
                    query.model
                ],
                |row| Ok((row.get::<_, String>(0)?, read_attempt(row)?)),
            )
            .map_err(|_| storage_error())?;
        for row in rows {
            let (id, attempt) = row.map_err(|_| storage_error())?;
            requests[*indices.get(&id).ok_or_else(storage_error)?]
                .attempts
                .push(attempt);
        }
    }
    let switches = {
        let mut stmt = tx.prepare("SELECT id,at,kind,from_slot,to_slot,reason,model,before_id,after_id FROM switches WHERE at>=?1 AND at<?2 AND (?3 IS NULL OR from_slot=?3 OR to_slot=?3) AND (?4 IS NULL OR model=?4) ORDER BY at DESC,id DESC LIMIT 51 OFFSET ?5").map_err(|_|storage_error())?;
        let rows = stmt
            .query_map(
                params![
                    ceil_millis(query.from),
                    ceil_millis(query.to),
                    query.account_id,
                    query.model,
                    query.offset.unwrap_or(0)
                ],
                read_switch,
            )
            .map_err(|_| storage_error())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| storage_error())?
    };
    let partial: Option<i64> = tx
        .query_row("SELECT partial_since FROM meta WHERE id=1", [], |row| {
            row.get(0)
        })
        .map_err(|_| storage_error())?;
    tx.commit().map_err(|_| storage_error())?;
    Ok(Snapshot {
        requests,
        switches,
        storage: if partial.is_some() {
            StorageState::Partial
        } else {
            StorageState::Ok
        },
    })
}

fn percentile(mut samples: Vec<u64>, numerator: usize, denominator: usize) -> Option<Counter> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    Some(Counter(
        samples[(samples.len() * numerator).div_ceil(denominator) - 1] as u128,
    ))
}

fn add(total: &mut Option<Counter>, value: u64) {
    total.get_or_insert(Counter(0)).0 += value as u128;
}

fn aggregate<'a>(requests: impl Iterator<Item = &'a RequestFinal>, slot: Option<&str>) -> Stats {
    let mut stats = Stats::default();
    let mut paired_input = 0u128;
    let mut hit_requests = 0u128;
    let (mut prompts, mut ttfts, mut durations) = (Vec::new(), Vec::new(), Vec::new());
    for request in requests {
        if slot.is_some_and(|slot| !request.attempts.iter().any(|a| a.account_id == slot)) {
            continue;
        }
        stats.requests.0 += 1;
        match request.status {
            RequestStatus::Success => stats.successes.0 += 1,
            RequestStatus::Error => stats.errors.0 += 1,
            RequestStatus::Cancelled => stats.cancelled.0 += 1,
        }
        for (index, attempt) in request.attempts.iter().enumerate() {
            if slot.is_some_and(|slot| attempt.account_id != slot) {
                continue;
            }
            stats.attempts.0 += 1;
            if let Some(previous) = index.checked_sub(1).map(|i| &request.attempts[i]) {
                if previous.account_id == attempt.account_id {
                    stats.retries.0 += 1;
                } else {
                    stats.failovers.0 += 1;
                }
            }
            if !attempt.complete {
                continue;
            }
            if let Some(input) = attempt.input {
                add(&mut stats.input, input);
                stats.coverage.input_n.0 += 1;
            }
            if let Some(output) = attempt.output {
                add(&mut stats.output, output);
                stats.coverage.output_n.0 += 1;
            }
            if let Some((input, cached)) = attempt.input.zip(attempt.cached).filter(|(i, c)| c <= i)
            {
                add(&mut stats.cached, cached);
                add(&mut stats.uncached, input - cached);
                paired_input += input as u128;
                stats.coverage.paired_n.0 += 1;
            }
        }
        if request.status != RequestStatus::Success
            || slot.is_some_and(|slot| request.final_slot.as_deref() != Some(slot))
        {
            continue;
        }
        durations.push(request.duration_ms);
        if let Some(ttft) = request.ttft_ms {
            ttfts.push(ttft);
        }
        let Some(last) = request
            .attempts
            .last()
            .filter(|a| a.complete && a.outcome == AttemptOutcome::Success)
        else {
            continue;
        };
        if let Some(input) = last.input {
            prompts.push(input);
        }
        if let Some((_, cached)) = last
            .input
            .zip(last.cached)
            .filter(|(i, c)| *i > 0 && c <= i)
        {
            stats.coverage.hit_request_denom.0 += 1;
            hit_requests += u128::from(cached > 0);
        }
    }
    if paired_input > 0 {
        let hit = 100.0 * stats.cached.unwrap_or_default().0 as f64 / paired_input as f64;
        stats.hit_pct = Some(hit);
        stats.miss_pct = Some(100.0 - hit);
    }
    if stats.coverage.hit_request_denom.0 > 0 {
        stats.requests_with_hit_pct =
            Some(100.0 * hit_requests as f64 / stats.coverage.hit_request_denom.0 as f64);
    }
    stats.coverage.prompt_n = Counter(prompts.len() as u128);
    stats.coverage.ttft_n = Counter(ttfts.len() as u128);
    stats.coverage.duration_n = Counter(durations.len() as u128);
    stats.p50_input = percentile(prompts.clone(), 1, 2);
    stats.p95_input = percentile(prompts, 95, 100);
    stats.p50_ttft_ms = percentile(ttfts, 1, 2);
    stats.p95_duration_ms = percentile(durations, 95, 100);
    stats
}

pub fn get_usage(db: &OpsStore, query: &UsageQuery) -> Result<UsageView, ErrorPayload> {
    let snapshot = read_snapshot(db, query)?;
    let slot = query.account_id.as_deref();
    let summary = aggregate(snapshot.requests.iter(), slot);
    let width = if query.to - query.from <= Duration::hours(24) {
        Duration::hours(1)
    } else {
        Duration::days(1)
    };
    let first = query.from.timestamp().div_euclid(width.num_seconds()) * width.num_seconds();
    let mut start = DateTime::from_timestamp(first, 0).ok_or_else(storage_error)?;
    let mut buckets = Vec::new();
    while start < query.to {
        let end = start
            .checked_add_signed(width)
            .unwrap_or(query.to)
            .min(query.to);
        let clipped = start.max(query.from);
        buckets.push(Bucket {
            start: clipped,
            end,
            stats: aggregate(
                snapshot
                    .requests
                    .iter()
                    .filter(|r| r.ended_at >= clipped && r.ended_at < end),
                slot,
            ),
        });
        start = end;
    }
    let slots: BTreeSet<_> = snapshot
        .requests
        .iter()
        .flat_map(|r| r.attempts.iter())
        .map(|a| a.account_id.as_str())
        .filter(|id| slot.is_none_or(|slot| slot == *id))
        .collect();
    let models: BTreeSet<_> = snapshot.requests.iter().map(|r| r.model.as_str()).collect();
    let by_slot = slots
        .into_iter()
        .map(|key| Group {
            key: key.into(),
            stats: aggregate(snapshot.requests.iter(), Some(key)),
        })
        .collect();
    let by_model = models
        .into_iter()
        .map(|key| Group {
            key: key.into(),
            stats: aggregate(snapshot.requests.iter().filter(|r| r.model == key), slot),
        })
        .collect();
    let mut switches = snapshot.switches;
    let next_offset = if switches.len() > 50 {
        switches.truncate(50);
        query.offset.unwrap_or(0).checked_add(50)
    } else {
        None
    };
    Ok(UsageView {
        summary,
        buckets,
        by_slot,
        by_model,
        switches,
        next_offset,
        storage: snapshot.storage,
    })
}

pub fn export_usage(db: &OpsStore, query: ExportQuery) -> Result<ExportView, ErrorPayload> {
    let from = query.from;
    let to = query.to;
    let view = get_usage(db, &query.into())?;
    let by_slot = view
        .by_slot
        .into_iter()
        .enumerate()
        .map(|(i, group)| Group {
            key: format!("Slot {}", i + 1),
            stats: group.stats,
        })
        .collect();
    Ok(ExportView {
        version: 1,
        from,
        to,
        summary: view.summary,
        buckets: view.buckets,
        by_slot,
        by_model: view.by_model,
        storage: view.storage,
    })
}

#[cfg(test)]
mod tests;
