use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone, Debug)]
pub(crate) struct ReadReport {
    pub started: Instant,
    pub successful: HashSet<String>,
    pub retryable: HashSet<String>,
    pub terminal: HashSet<String>,
}

#[derive(Default)]
struct State {
    next: u64,
    active: HashMap<u64, Instant>,
    committed: HashMap<String, u64>,
    latest: Option<ReadReport>,
}

pub(crate) struct QuotaReads {
    pub merge: Mutex<()>,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
}

impl Default for QuotaReads {
    fn default() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            merge: Mutex::new(()),
            state: Mutex::new(State::default()),
            changed,
        }
    }
}

impl QuotaReads {
    pub fn begin(self: &Arc<Self>) -> ReadLease {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.next = state
            .next
            .checked_add(1)
            .expect("quota read sequence exhausted");
        let id = state.next;
        let started = Instant::now();
        state.active.insert(id, started);
        ReadLease {
            owner: self.clone(),
            id,
            started,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn snapshot(&self) -> (bool, Option<ReadReport>) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (!state.active.is_empty(), state.latest.clone())
    }

    // Called only within the state-file merge closure. A failed disk commit never advances the fence.
    pub fn can_commit(&self, id: u64, account: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .committed
            .get(account)
            .is_none_or(|latest| id >= *latest)
    }

    pub fn committed(&self, id: u64, accounts: &HashSet<String>, present: &HashSet<String>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .committed
            .retain(|account, _| present.contains(account));
        for account in accounts {
            state
                .committed
                .entry(account.clone())
                .and_modify(|latest| *latest = (*latest).max(id))
                .or_insert(id);
        }
    }
}

pub(crate) struct ReadLease {
    owner: Arc<QuotaReads>,
    pub id: u64,
    started: Instant,
}

impl ReadLease {
    pub fn publish(
        &self,
        successful: HashSet<String>,
        retryable: HashSet<String>,
        terminal: HashSet<String>,
    ) {
        let mut state = self.owner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .latest
            .as_ref()
            .is_none_or(|latest| self.started >= latest.started)
        {
            state.latest = Some(ReadReport {
                started: self.started,
                successful,
                retryable,
                terminal,
            });
        }
    }
}

impl Drop for ReadLease {
    fn drop(&mut self) {
        self.owner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .remove(&self.id);
        self.owner
            .changed
            .send_modify(|value| *value = value.wrapping_add(1));
    }
}
