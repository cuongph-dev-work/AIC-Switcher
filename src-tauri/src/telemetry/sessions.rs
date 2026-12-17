use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{HashMap,HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

const ACTIVE_LIMIT: usize = 1024;
const SEGMENT_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Context {
    pub epoch: u64,
    pub generation: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    identity: [u8; 32],
    model: String,
}
struct Segment {
    nonce: [u8; 16],
    last_used: Instant,
}
struct Pending {
    identity: Option<[u8; 32]>,
    key: Option<Key>,
    tag: Option<String>,
    resolved: bool,
    trusted: bool,
}
#[derive(Default)]
struct Book {
    context: Option<Context>,
    active: HashMap<Uuid, Pending>,
    segments: HashMap<Key, Segment>,
    overflow: usize,
}

pub(crate) struct SessionTracker {
    secret: [u8; 32],
    book: Mutex<Book>,
}
pub(crate) struct SessionAdmission {
    tracker: Arc<SessionTracker>,
    id: Uuid,
    context: Context,
    tracked: bool,
    overflow: bool,
    closed: bool,
    pub at: DateTime<Utc>,
    pub start: Instant,
}

fn explicit_session<'a>(headers: &'a HeaderMap, body: &'a Value) -> Option<&'a str> {
    let mut selected = None;
    let mut accept = |raw: &'a str| -> Option<()> {
        let value = raw.trim();
        if value.is_empty() || value.len() > 256 || selected.is_some_and(|old| old != value) {
            return None;
        }
        selected = Some(value);
        Some(())
    };
    for name in [
        "session_id",
        "x-session-id",
        "session-id",
        "openai-session-id",
    ] {
        for value in headers.get_all(name) {
            accept(value.to_str().ok()?)?;
        }
    }
    for path in ["/metadata/session_id", "/metadata/sessionId"] {
        if let Some(value) = body.pointer(path) {
            accept(value.as_str()?)?;
        }
    }
    selected
}

impl Book {
    fn refresh(&mut self, context: Context) -> bool {
        // An old in-flight request cannot reset caches belonging to a newer clear or loss barrier.
        if self.context.is_some_and(|old| context < old) {
            return false;
        }
        if self.context != Some(context) {
            self.active.clear();
            self.segments.clear();
            self.overflow = 0;
            self.context = Some(context);
        }
        true
    }

    fn rotate(&mut self, key: &Key) {
        if let Some(segment) = self.segments.get_mut(key) {
            segment.nonce = *Uuid::new_v4().as_bytes();
            segment.last_used = Instant::now();
        }
    }

    fn nonce(&mut self, key: &Key) -> [u8; 16] {
        if !self.segments.contains_key(key) && self.segments.len() >= SEGMENT_LIMIT {
            let active:HashSet<_>=self.active.values().filter_map(|pending|pending.key.as_ref()).collect();
            let oldest = self
                .segments
                .iter()
                .filter(|(key, _)| !active.contains(*key))
                .min_by_key(|(_, segment)| segment.last_used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.segments.remove(&oldest);
            }
        }
        let segment = self.segments.entry(key.clone()).or_insert_with(|| Segment {
            nonce: *Uuid::new_v4().as_bytes(),
            last_used: Instant::now(),
        });
        segment.last_used = Instant::now();
        segment.nonce
    }
}

impl SessionTracker {
    pub fn new() -> Self {
        let mut secret = [0; 32];
        OsRng.fill_bytes(&mut secret);
        Self {
            secret,
            book: Mutex::new(Book::default()),
        }
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC accepts a fixed 32-byte key");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    pub fn reset(&self, context: Context) {
        self.book
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .refresh(context);
    }

    pub fn admit(self: &Arc<Self>, context: Context) -> SessionAdmission {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let current = book.refresh(context);
        let id = Uuid::new_v4();
        let tracked = current && book.active.len() < ACTIVE_LIMIT && book.overflow == 0;
        let overflow = current && !tracked;
        if tracked {
            book.active.insert(
                id,
                Pending {
                    identity: None,
                    key: None,
                    tag: None,
                    resolved: false,
                    trusted: true,
                },
            );
        }
        if overflow {
            if book.overflow == 0 {
                for pending in book.active.values_mut() {
                    pending.trusted = false;
                }
                for segment in book.segments.values_mut() {
                    segment.nonce = *Uuid::new_v4().as_bytes();
                }
            }
            book.overflow += 1;
        }
        SessionAdmission {
            tracker: self.clone(),
            id,
            context,
            tracked,
            overflow,
            closed: false,
            at: Utc::now(),
            start: Instant::now(),
        }
    }
}

impl SessionAdmission {
    pub fn resolve(&mut self, headers: &HeaderMap, body: &Value, model: &str, current: Context) {
        let identity = explicit_session(headers, body)
            .map(|id| self.tracker.mac(&[b"aisw-identity-v1\0", id.as_bytes()]));
        let key = identity
            .filter(|_| model != "unknown" && crate::ops_store::valid_model_code(model))
            .map(|identity| Key {
                identity,
                model: model.into(),
            });
        let mut book = self.tracker.book.lock().unwrap_or_else(|e| e.into_inner());
        if !book.refresh(current) || self.context != current || !self.tracked {
            return;
        }
        let Some(pending) = book.active.get_mut(&self.id) else {
            return;
        };
        pending.resolved = true;
        pending.key = key.clone();
        pending.identity = identity;
        let Some(key) = key else {
            pending.trusted = false;
            if let Some(identity) = identity {
                for peer in book
                    .active
                    .values_mut()
                    .filter(|peer| peer.identity == Some(identity))
                {
                    peer.trusted = false;
                }
                for (key, segment) in &mut book.segments {
                    if key.identity == identity {
                        segment.nonce = *Uuid::new_v4().as_bytes();
                    }
                }
            }
            return;
        };
        let overlap = book.active.iter().any(|(id, pending)| {
            *id != self.id
                && (pending.key.as_ref() == Some(&key)
                    || (pending.resolved
                        && pending.key.is_none()
                        && pending.identity == Some(key.identity)))
        });
        if overlap {
            for pending in book
                .active
                .values_mut()
                .filter(|pending| pending.key.as_ref() == Some(&key))
            {
                pending.trusted = false;
            }
            book.rotate(&key);
        }
        let nonce = book.nonce(&key);
        let digest = self.tracker.mac(&[
            b"aisw-session-v1\0",
            &key.identity,
            &(model.len() as u16).to_be_bytes(),
            model.as_bytes(),
            &nonce,
            &current.epoch.to_be_bytes(),
            &current.generation.to_be_bytes(),
        ]);
        let mut tag = String::with_capacity(64);
        for byte in digest {
            tag.push(b"0123456789abcdef"[(byte >> 4) as usize] as char);
            tag.push(b"0123456789abcdef"[(byte & 15) as usize] as char);
        }
        book.active
            .get_mut(&self.id)
            .expect("admission remains present")
            .tag = Some(tag);
    }

    /// Keep completion publication ordered with new admissions; unresolved uploads cannot prove a safe pair.
    pub fn complete<T>(
        mut self,
        current: Context,
        publish: impl FnOnce(Option<String>, DateTime<Utc>) -> T,
    ) -> T {
        let mut book = self.tracker.book.lock().unwrap_or_else(|e| e.into_inner());
        let valid = book.refresh(current);
        self.closed = true;
        let mut tag = None;
        if valid && self.context == current {
            if self.overflow {
                book.overflow = book.overflow.saturating_sub(1);
            }
            if let Some(mut pending) = book.active.remove(&self.id) {
                if pending.key.is_some() {
                    for unknown in book.active.values_mut().filter(|other| !other.resolved) {
                        unknown.trusted = false;
                        pending.trusted = false;
                    }
                }
                if book.overflow > 0 {
                    pending.trusted = false;
                }
                if pending.trusted {
                    tag = pending.tag;
                } else if let Some(key) = pending.key {
                    book.rotate(&key);
                }
            }
        }
        publish(tag, Utc::now())
    }
}

impl Drop for SessionAdmission {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let mut book = self.tracker.book.lock().unwrap_or_else(|e| e.into_inner());
        if book.context != Some(self.context) {
            return;
        }
        if self.overflow {
            book.overflow = book.overflow.saturating_sub(1);
        }
        book.active.remove(&self.id);
    }
}

#[cfg(test)]
mod tests;
