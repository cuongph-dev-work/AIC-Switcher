mod integration;
mod sessions;
pub use integration::start_app_worker;
pub(crate) use sessions::{Context as SessionContext, SessionAdmission};

use crate::ops_store::{OpsStore, TelemetryRecord, TelemetryWriteError};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;

pub const QUEUE_CAPACITY: usize = 1024;
const BATCH_SIZE: usize = 100;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(2);

struct Jobs {
    active: usize,
    stop_at: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Loss {
    epoch: u64,
    generation: u64,
    at: DateTime<Utc>,
}

struct Envelope {
    record: TelemetryRecord,
    generation: u64,
}

pub struct Telemetry {
    sessions: Arc<sessions::SessionTracker>,
    db: Arc<OpsStore>,
    sender: mpsc::Sender<Envelope>,
    jobs: Mutex<Jobs>,
    loss: Mutex<Option<Loss>>,
    continuity: AtomicU64,
    changed: Notify,
    finished: watch::Sender<Option<bool>>,
}

pub struct TelemetryJob {
    owner: Arc<Telemetry>,
    epoch: u64,
    generation: u64,
}

pub struct TelemetryWriter {
    owner: Arc<Telemetry>,
    receiver: mpsc::Receiver<Envelope>,
    initialized: bool,
    next_write: Instant,
}

impl Telemetry {
    pub fn channel(db: Arc<OpsStore>) -> (Arc<Self>, TelemetryWriter) {
        Self::with_capacity(db, QUEUE_CAPACITY)
    }

    fn with_capacity(db: Arc<OpsStore>, capacity: usize) -> (Arc<Self>, TelemetryWriter) {
        let (sender, receiver) = mpsc::channel(capacity);
        let (finished, _) = watch::channel(None);
        let owner = Arc::new(Self {
            sessions: Arc::new(sessions::SessionTracker::new()),
            db,
            sender,
            jobs: Mutex::new(Jobs {
                active: 0,
                stop_at: None,
            }),
            loss: Mutex::new(None),
            continuity: AtomicU64::new(0),
            changed: Notify::new(),
            finished,
        });
        (
            owner.clone(),
            TelemetryWriter {
                owner,
                receiver,
                initialized: false,
                next_write: Instant::now(),
            },
        )
    }

    pub fn begin(self: &Arc<Self>) -> Option<TelemetryJob> {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if jobs.stop_at.is_some() || self.sender.is_closed() {
            return None;
        }
        jobs.active += 1;
        Some(TelemetryJob {
            owner: self.clone(),
            epoch: self.db.epoch(),
            generation: self.continuity.load(Ordering::Acquire),
        })
    }

    pub fn submit(self: &Arc<Self>, record: TelemetryRecord) -> bool {
        self.begin().is_some_and(|job| job.submit(record))
    }

    pub fn queued(&self) -> usize {
        self.sender.max_capacity() - self.sender.capacity()
    }

    pub fn generation(&self) -> u64 {
        self.continuity.load(Ordering::Acquire)
    }

    fn lost(&self, epoch: u64) {
        if epoch != self.db.epoch() {
            return;
        }
        let generation = self.continuity.fetch_add(1, Ordering::AcqRel) + 1;
        let mut loss = self.loss.lock().unwrap_or_else(|e| e.into_inner());
        let at = loss
            .filter(|loss| loss.epoch == epoch)
            .map_or_else(Utc::now, |loss| loss.at);
        *loss = Some(Loss {
            epoch,
            generation,
            at,
        });
        self.changed.notify_one();
    }

    pub fn on_clear(&self, epoch: u64) {
        let generation = self.continuity.fetch_add(1, Ordering::AcqRel) + 1;
        let mut loss = self.loss.lock().unwrap_or_else(|e| e.into_inner());
        if loss.is_some_and(|loss| loss.epoch < epoch) {
            *loss = None;
        }
        drop(loss);
        self.sessions.reset(SessionContext { epoch, generation });
        self.changed.notify_one();
    }

    pub fn request_shutdown(&self) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.stop_at
            .get_or_insert_with(|| Instant::now() + SHUTDOWN_BUDGET);
        self.changed.notify_one();
    }

    pub async fn shutdown(&self) -> bool {
        self.request_shutdown();
        let deadline = self
            .jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop_at
            .expect("shutdown deadline");
        let mut done = self.finished.subscribe();
        let wait = async {
            loop {
                if let Some(clean) = *done.borrow_and_update() {
                    return clean;
                }
                if done.changed().await.is_err() {
                    return false;
                }
            }
        };
        tokio::time::timeout_at(deadline, wait)
            .await
            .unwrap_or(false)
    }
}

impl TelemetryJob {
    pub fn publish_serving(&self, event: &crate::models::FailoverEvent) -> bool {
        let Ok(at) = DateTime::parse_from_rfc3339(&event.timestamp) else {
            return false;
        };
        self.submit(TelemetryRecord::Serving {
            epoch: self.epoch,
            event: crate::models::ops::Switch {
                id: uuid::Uuid::new_v4().to_string(),
                at: at.with_timezone(&Utc),
                kind: crate::models::ops::SwitchKind::Serving,
                from_slot: Some(event.from_account_id.clone()),
                to_slot: event.to_account_id.clone(),
                reason: event.reason.into(),
                model: None,
                before_id: None,
                after_id: None,
            },
        })
    }
    pub(crate) fn current_session_context(&self) -> SessionContext {
        SessionContext {
            epoch: self.owner.db.epoch(),
            generation: self.owner.generation(),
        }
    }

    pub(crate) fn admit_session(&self) -> SessionAdmission {
        self.owner.sessions.admit(SessionContext {
            epoch: self.epoch,
            generation: self.generation,
        })
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn submit(&self, record: TelemetryRecord) -> bool {
        if record.epoch() != self.epoch || self.epoch != self.owner.db.epoch() {
            return false;
        }
        if self
            .owner
            .sender
            .try_send(Envelope {
                record,
                generation: self.generation,
            })
            .is_err()
        {
            self.owner.lost(self.epoch);
            return false;
        }
        true
    }
}

impl Drop for TelemetryJob {
    fn drop(&mut self) {
        self.owner
            .jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active -= 1;
        self.owner.changed.notify_one();
    }
}

async fn disk<T: Send + 'static, F>(db: Arc<OpsStore>, work: F) -> Result<T, TelemetryWriteError>
where
    F: Fn(&OpsStore) -> Result<T, TelemetryWriteError> + Send + Sync + 'static,
{
    let work = Arc::new(work);
    for attempt in 0..2 {
        let (db, work) = (db.clone(), work.clone());
        let result = tokio::task::spawn_blocking(move || work(&db))
            .await
            .map_err(|_| TelemetryWriteError::Unavailable)?;
        if result.as_ref().err() != Some(&TelemetryWriteError::Busy) || attempt == 1 {
            return result;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(TelemetryWriteError::Unavailable)
}

impl TelemetryWriter {
    fn failed(&mut self, records: &[TelemetryRecord]) {
        for record in records {
            self.owner.lost(record.epoch());
        }
        self.next_write = Instant::now() + FLUSH_INTERVAL;
    }

    async fn flush(
        &mut self,
        batch: &mut Vec<Envelope>,
        registry: &HashSet<String>,
        changed: &(dyn Fn() + Send + Sync),
    ) -> bool {
        let records: Vec<_> = std::mem::take(batch)
            .into_iter()
            .map(|mut item| {
                if item.generation != self.owner.generation() {
                    if let TelemetryRecord::Request(request) = &mut item.record {
                        request.session_tag = None;
                    }
                }
                item.record
            })
            .collect();
        if Instant::now() < self.next_write {
            for record in records {
                self.owner.lost(record.epoch());
            }
            return false;
        }
        let mut did_change = false;
        if !self.initialized {
            if disk(self.owner.db.clone(), |db| {
                db.begin_telemetry_session(Utc::now())
            })
            .await
            .is_err()
            {
                self.failed(&records);
                return false;
            }
            self.initialized = true;
            did_change = true;
        }
        let loss = *self.owner.loss.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(loss) = loss {
            if disk(self.owner.db.clone(), move |db| {
                db.mark_telemetry_partial_for_epoch(loss.epoch, loss.at)
            })
            .await
            .is_err()
            {
                self.failed(&records);
                return false;
            }
            let mut current = self.owner.loss.lock().unwrap_or_else(|e| e.into_inner());
            if *current == Some(loss) {
                *current = None;
            }
            did_change |= loss.epoch == self.owner.db.epoch();
        }
        if !records.is_empty() {
            let registry = registry.clone();
            let records = Arc::new(records);
            let copy = records.clone();
            match disk(self.owner.db.clone(), move |db| {
                db.commit_telemetry(&copy, &registry)
            })
            .await
            {
                Ok(inserted) => did_change |= inserted > 0,
                Err(_) => {
                    self.failed(&records);
                    return false;
                }
            }
        }
        if did_change {
            changed();
        }
        true
    }

    pub async fn run(
        mut self,
        registry: Arc<dyn Fn() -> HashSet<String> + Send + Sync>,
        changed: Arc<dyn Fn() + Send + Sync>,
    ) {
        let mut batch = Vec::with_capacity(BATCH_SIZE);
        let mut interval = tokio::time::interval(FLUSH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut next_prune = Instant::now() + Duration::from_secs(24 * 60 * 60);
        let mut last_flush_ok = self.flush(&mut batch, &registry(), changed.as_ref()).await;
        let clean = loop {
            let owner = self.owner.clone();
            let notified = owner.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (active, deadline) = {
                let jobs = owner.jobs.lock().unwrap_or_else(|e| e.into_inner());
                (jobs.active, jobs.stop_at)
            };
            if let Some(deadline) = deadline {
                while batch.len() < BATCH_SIZE {
                    match self.receiver.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => break,
                    }
                }
                if Instant::now() >= deadline {
                    break false;
                }
                let result = tokio::time::timeout_at(
                    deadline,
                    self.flush(&mut batch, &registry(), changed.as_ref()),
                )
                .await;
                last_flush_ok = result.unwrap_or(false);
                if active == 0 && self.receiver.is_empty() {
                    if !last_flush_ok {
                        break false;
                    }
                    self.receiver.close();
                    let finish = disk(owner.db.clone(), move |db| {
                        db.finish_telemetry_session_before(deadline.into_std())
                    });
                    break tokio::time::timeout_at(deadline, finish)
                        .await
                        .is_ok_and(|result| result.is_ok());
                }
            }
            if Instant::now() >= next_prune {
                match disk(owner.db.clone(), |db| db.prune_telemetry(Utc::now())).await {
                    Ok(()) => changed(),
                    Err(_) => owner.lost(owner.db.epoch()),
                }
                next_prune = Instant::now() + Duration::from_secs(24 * 60 * 60);
            }
            tokio::select! {
                item=self.receiver.recv()=> {
                    match item {Some(item)=>batch.push(item),None=>break false}
                }
                _=interval.tick()=> {last_flush_ok=self.flush(&mut batch,&registry(),changed.as_ref()).await;}
                _=&mut notified=> {
                    if last_flush_ok && owner.loss.lock().unwrap_or_else(|e|e.into_inner()).is_some() {
                        last_flush_ok=self.flush(&mut batch,&registry(),changed.as_ref()).await;
                    }
                }
                _=tokio::time::sleep_until(deadline.unwrap_or_else(||Instant::now()+Duration::from_secs(24*60*60))),if deadline.is_some()=> {break false;}
            }
            if batch.len() >= BATCH_SIZE {
                last_flush_ok = self.flush(&mut batch, &registry(), changed.as_ref()).await;
            }
            if !last_flush_ok {
                tokio::task::yield_now().await;
            }
        };
        self.owner.finished.send_replace(Some(clean));
    }
}

#[cfg(test)]
mod tests;
