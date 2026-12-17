use super::{
    event_usage_object, extract_sse_frame_payload, find_next_sse_frame_end, ProxyRuntimeState,
    MAX_SSE_BUFFER_BYTES,
};
use crate::ops_store::{
    AttemptFinal, AttemptOutcome, RequestFinal, RequestStatus, TelemetryRecord,
};
use crate::telemetry::{SessionAdmission, TelemetryJob};
use chrono::Utc;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct OptionalUsage {
    input: Option<u64>,
    cached: Option<u64>,
    output: Option<u64>,
}

fn terminal_error(value: &Value) -> bool {
    matches!(
        value.get("status").and_then(Value::as_str),
        Some("failed" | "incomplete" | "cancelled")
    ) || matches!(
        value.get("type").and_then(Value::as_str),
        Some("response.failed" | "response.incomplete" | "error")
    ) || value.get("error").is_some_and(|error| !error.is_null())
}

impl OptionalUsage {
    fn parse(value: &Value) -> Self {
        let input = value
            .get("input_tokens")
            .or_else(|| value.get("prompt_tokens"))
            .and_then(Value::as_u64);
        let output = value
            .get("output_tokens")
            .or_else(|| value.get("completion_tokens"))
            .and_then(Value::as_u64);
        let cached = value
            .pointer("/input_tokens_details/cached_tokens")
            .or_else(|| value.get("cached_input_tokens"))
            .or_else(|| value.pointer("/prompt_tokens_details/cached_tokens"))
            .and_then(Value::as_u64)
            .filter(|cached| input.is_none_or(|input| *cached <= input));
        Self {
            input,
            cached,
            output,
        }
    }
    fn known(&self) -> bool {
        self.input.is_some() || self.cached.is_some() || self.output.is_some()
    }
}

struct TraceState {
    record: RequestFinal,
    ended: Vec<bool>,
    finalized: Vec<bool>,
    emitted: bool,
    finished: bool,
    start: Instant,
}

pub(super) struct InferenceTrace {
    job: TelemetryJob,
    state: Arc<Mutex<TraceState>>,
    session: Option<SessionAdmission>,
}
pub(super) struct TraceAdmission {
    id: String,
    job: TelemetryJob,
    session: SessionAdmission,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(i64::MAX as u128) as u64
}

fn finish_attempt(state: &mut TraceState, index: usize) {
    if state.ended[index] {
        return;
    }
    state.ended[index] = true;
    let attempt = &mut state.record.attempts[index];
    attempt.ended_at = Utc::now();
    if !state.finalized[index] && attempt.outcome == AttemptOutcome::Success {
        attempt.outcome = AttemptOutcome::Aborted;
        state.record.status = RequestStatus::Cancelled;
    }
}

impl TraceAdmission {
    pub(super) fn begin(runtime: &ProxyRuntimeState) -> Option<Self> {
        let job = runtime.telemetry.get()?.begin()?;
        let session = job.admit_session();
        Some(Self {
            id: Uuid::new_v4().to_string(),
            job,
            session,
        })
    }

    #[cfg(test)]
    pub(super) fn accept(self, runtime: &ProxyRuntimeState, model: &str) -> InferenceTrace {
        self.accept_with_session(runtime, model, &axum::http::HeaderMap::new(), &Value::Null)
    }

    pub(super) fn accept_with_session(
        mut self,
        runtime: &ProxyRuntimeState,
        model: &str,
        headers: &axum::http::HeaderMap,
        body: &Value,
    ) -> InferenceTrace {
        let model = if runtime
            .model_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|m| m == model)
        {
            model.to_string()
        } else {
            "unknown".into()
        };
        self.session
            .resolve(headers, body, &model, self.job.current_session_context());
        let record = RequestFinal {
            routing_reason: None,
            id: self.id,
            epoch: self.job.epoch(),
            started_at: self.session.at,
            ended_at: self.session.at,
            session_tag: None,
            model,
            status: RequestStatus::Cancelled,
            final_slot: None,
            ttft_ms: None,
            duration_ms: 0,
            attempts: Vec::new(),
        };
        InferenceTrace {
            job: self.job,
            state: Arc::new(Mutex::new(TraceState {
                record,
                ended: Vec::new(),
                finalized: Vec::new(),
                emitted: false,
                finished: false,
                start: self.session.start,
            })),
            session: Some(self.session),
        }
    }
}

impl InferenceTrace {
    fn note_failover(&self, reason: crate::models::FailoverReason) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record
            .routing_reason = Some(reason.into());
    }
    pub(super) fn error(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.record.status = RequestStatus::Error;
        state.finished = true;
    }
}

#[derive(Clone, Copy)]
pub(super) struct FailoverTelemetry<'a> {
    job: Option<&'a TelemetryJob>,
    trace: Option<&'a InferenceTrace>,
}
impl<'a> FailoverTelemetry<'a> {
    pub(super) fn from_trace(trace: Option<&'a InferenceTrace>) -> Self {
        Self {
            job: trace.map(|trace| &trace.job),
            trace,
        }
    }
    pub(super) fn from_job(job: Option<&'a TelemetryJob>) -> Self {
        Self { job, trace: None }
    }
    pub(super) fn publish(&self, event: &crate::models::FailoverEvent) {
        if let Some(trace) = self.trace {
            trace.note_failover(event.reason);
        }
        if let Some(job) = self.job {
            job.publish_serving(event);
        }
    }
}

impl Drop for InferenceTrace {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.emitted {
            return;
        }
        for index in 0..state.record.attempts.len() {
            finish_attempt(&mut state, index);
        }
        if !state.finished {
            state.record.status = RequestStatus::Cancelled;
        }
        state.emitted = true;
        let context = self.job.current_session_context();
        let session = self.session.take();
        let mut publish = |tag, at| {
            state.record.session_tag = tag;
            state.record.ended_at = at;
            state.record.duration_ms = elapsed_ms(state.start);
            self.job
                .submit(TelemetryRecord::Request(state.record.clone()));
        };
        if let Some(session) = session {
            session.complete(context, publish);
        } else {
            publish(None, Utc::now());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Unknown,
    Json,
    Sse,
}

pub(super) struct AttemptObserver {
    state: Option<Arc<Mutex<TraceState>>>,
    index: usize,
    pending: Vec<u8>,
    scan_offset: usize,
    prefix_offset: usize,
    kind: BodyKind,
    truncated: bool,
    usage: OptionalUsage,
    http_success: bool,
}

impl AttemptObserver {
    pub(super) fn new(trace: Option<&InferenceTrace>, slot: &str) -> Self {
        let state = trace.map(|trace| trace.state.clone());
        let index = state
            .as_ref()
            .map(|state| {
                let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                let index = state.record.attempts.len();
                let now = Utc::now();
                state.record.attempts.push(AttemptFinal {
                    ordinal: index as u32 + 1,
                    account_id: slot.into(),
                    started_at: now,
                    ended_at: now,
                    http_status: None,
                    outcome: AttemptOutcome::Aborted,
                    input: None,
                    cached: None,
                    output: None,
                    complete: false,
                });
                state.ended.push(false);
                state.finalized.push(false);
                state.record.final_slot = Some(slot.into());
                state.record.status = RequestStatus::Cancelled;
                state.finished = false;
                index
            })
            .unwrap_or(0);
        Self {
            state,
            index,
            pending: Vec::new(),
            scan_offset: 0,
            prefix_offset: 0,
            kind: BodyKind::Unknown,
            truncated: false,
            usage: OptionalUsage::default(),
            http_success: false,
        }
    }

    pub(super) fn http_status(&mut self, status: u16) {
        self.http_success = (200..300).contains(&status);
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.record.attempts[self.index].http_status = Some(status);
            state.record.attempts[self.index].outcome = if self.http_success {
                AttemptOutcome::Success
            } else {
                AttemptOutcome::Http
            };
            if !self.http_success {
                state.record.status = RequestStatus::Error;
            }
        }
        if !self.http_success {
            self.finish();
        }
    }

    fn confirm(&mut self, success: bool) {
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            let success = success && self.http_success;
            let attempt = &mut state.record.attempts[self.index];
            attempt.input = self.usage.input;
            attempt.cached = self.usage.cached;
            attempt.output = self.usage.output;
            attempt.complete = true;
            attempt.outcome = if success {
                AttemptOutcome::Success
            } else {
                AttemptOutcome::Http
            };
            state.finalized[self.index] = true;
            state.record.status = if success {
                RequestStatus::Success
            } else {
                RequestStatus::Error
            };
        }
        self.finish();
    }

    fn event(&mut self, value: &Value) {
        if let Some(usage) = event_usage_object(value) {
            let next = OptionalUsage::parse(usage);
            if next.known() {
                self.usage = next;
            }
        }
        let event_type = value.get("type").and_then(Value::as_str).unwrap_or("");
        let content_delta = matches!(
            event_type,
            "response.output_text.delta" | "response.function_call_arguments.delta"
        ) && value
            .get("delta")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
            || value
                .pointer("/choices/0/delta/content")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            || value
                .pointer("/choices/0/delta/tool_calls")
                .and_then(Value::as_array)
                .is_some_and(|calls| !calls.is_empty());
        if content_delta {
            if let Some(state) = &self.state {
                let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                if state.record.ttft_ms.is_none() {
                    state.record.ttft_ms = Some(elapsed_ms(state.start));
                }
            }
        }
        if terminal_error(value) {
            self.confirm(false);
        } else if event_type == "response.completed" {
            self.confirm(true);
        }
    }

    pub(super) fn chunk(&mut self, chunk: &[u8]) {
        if self.state.is_none() || self.truncated {
            return;
        }
        if self.pending.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            self.pending.clear();
            self.truncated = true;
            return;
        }
        self.pending.extend_from_slice(chunk);
        if self.kind == BodyKind::Unknown {
            if let Some(first) = self.pending[self.prefix_offset..]
                .iter()
                .find(|b| !b.is_ascii_whitespace())
            {
                self.kind = if matches!(*first, b'{' | b'[') {
                    BodyKind::Json
                } else {
                    BodyKind::Sse
                };
            }
            self.prefix_offset = self.pending.len();
        }
        if self.kind != BodyKind::Sse {
            return;
        }
        let mut cursor = 0;
        let mut scan_start = self.scan_offset.saturating_sub(3);
        if scan_start > 0 && self.pending[scan_start] == b'\n' {
            scan_start -= 1;
        }
        if scan_start > 0
            && self.pending[scan_start] == b'\r'
            && scan_start + 1 < self.pending.len()
            && self.pending[scan_start + 1] == b'\n'
        {
            scan_start -= 1;
        }
        while let Some((end, next)) = find_next_sse_frame_end(&self.pending[scan_start..]) {
            let end = scan_start + end;
            let next = scan_start + next;
            if let Some(payload) = extract_sse_frame_payload(&self.pending[cursor..end]) {
                if payload.trim() == "[DONE]" {
                    let success = self.state.as_ref().is_none_or(|state| {
                        state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record
                            .status
                            != RequestStatus::Error
                    });
                    self.confirm(success);
                } else if let Ok(value) = serde_json::from_str::<Value>(payload.trim()) {
                    self.event(&value);
                }
            }
            cursor = next;
            scan_start = cursor;
        }
        if cursor > 0 {
            let remaining = self.pending.len() - cursor;
            self.pending.copy_within(cursor.., 0);
            self.pending.truncate(remaining);
        }
        self.scan_offset = self.pending.len();
    }

    pub(super) fn json(&mut self, value: &Value) {
        self.event(value);
        self.confirm(self.http_success && !terminal_error(value));
    }

    pub(super) fn body_complete(&mut self, body: &[u8]) {
        if let Ok(value) = serde_json::from_slice::<Value>(body) {
            self.json(&value);
        } else {
            self.confirm(self.http_success);
        }
    }

    pub(super) fn network_error(&mut self) {
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.finalized[self.index] {
                state.record.attempts[self.index].outcome = AttemptOutcome::Network;
                state.finalized[self.index] = true;
            }
            state.record.status = RequestStatus::Error;
            state.finished = true;
        }
        self.finish();
    }

    pub(super) fn success(&mut self) {
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            if state.finalized[self.index]
                && state.record.attempts[self.index].outcome == AttemptOutcome::Http
                && state.record.status == RequestStatus::Error
            {
                return;
            }
            state.record.status = RequestStatus::Success;
            state.record.attempts[self.index].outcome = AttemptOutcome::Success;
            state.finalized[self.index] = true;
        }
    }

    pub(super) fn eof(&mut self) {
        if self.kind == BodyKind::Json && !self.truncated {
            if let Ok(value) = serde_json::from_slice::<Value>(&self.pending) {
                self.json(&value);
                self.end_response();
                return;
            }
        }
        let finalized = self.state.as_ref().is_some_and(|state| {
            state.lock().unwrap_or_else(|e| e.into_inner()).finalized[self.index]
        });
        if !finalized {
            self.network_error();
        }
        self.end_response();
    }

    pub(super) fn end_response(&mut self) {
        if let Some(state) = &self.state {
            state.lock().unwrap_or_else(|e| e.into_inner()).finished = true;
        }
    }

    pub(super) fn cancelled(&mut self) {
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.record.status = RequestStatus::Cancelled;
            state.finished = true;
            if !state.finalized[self.index] {
                state.record.attempts[self.index].outcome = AttemptOutcome::Aborted;
                state.finalized[self.index] = true;
            }
        }
        self.finish();
    }

    pub(super) fn finish(&mut self) {
        if let Some(state) = &self.state {
            finish_attempt(
                &mut state.lock().unwrap_or_else(|e| e.into_inner()),
                self.index,
            );
        }
    }
}

impl Drop for AttemptObserver {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests;
