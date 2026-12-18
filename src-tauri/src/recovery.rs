use crate::app_state::AppController;
use crate::models::ops::{OpsArea, RecoveryState};
use crate::models::ToolId;
use crate::quota::coordination::ReadReport;
use crate::quota::{run_quota_tick_filtered, QuotaTrigger, WorkerQuotaTickPayload};
use chrono::Utc;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const COALESCE: Duration = Duration::from_secs(10);
const ATTEMPT_BUDGET: Duration = Duration::from_secs(30);
const RETRY_WAITS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(20)];

#[derive(Clone, Copy)]
pub(crate) struct PlatformSample {
    pub(crate) uptime_ms: u64,
    pub(crate) active_ms: u64,
    pub(crate) online: Option<bool>,
}

fn platform_sample() -> PlatformSample {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::GetNetworkConnectivityHint,
            Networking::WinSock::{NetworkConnectivityLevelHintNone, NL_NETWORK_CONNECTIVITY_HINT},
            System::{
                SystemInformation::GetTickCount64, WindowsProgramming::QueryUnbiasedInterruptTime,
            },
        };
        let mut active = 0;
        let mut network = std::mem::MaybeUninit::<NL_NETWORK_CONNECTIVITY_HINT>::zeroed();
        // Both APIs write fixed-size process-local output buffers and retain no pointers.
        let (uptime, unbiased_ok, network_ok) = unsafe {
            (
                GetTickCount64(),
                QueryUnbiasedInterruptTime(&mut active) != 0,
                GetNetworkConnectivityHint(network.as_mut_ptr()) == 0,
            )
        };
        let online = network_ok.then(|| unsafe {
            network.assume_init().ConnectivityLevel != NetworkConnectivityLevelHintNone
        });
        PlatformSample {
            uptime_ms: uptime,
            active_ms: if unbiased_ok { active / 10_000 } else { uptime },
            online,
        }
    }
    #[cfg(not(windows))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let elapsed = START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64;
        PlatformSample {
            uptime_ms: elapsed,
            active_ms: elapsed,
            online: None,
        }
    }
}

pub(crate) fn scheduler_sample() -> (u64, Option<bool>) {
    let sample = platform_sample();
    (sample.active_ms, sample.online)
}

#[derive(Default)]
struct Signals {
    previous: Option<PlatformSample>,
    pending: Option<Instant>,
    active: bool,
    fresh_since: Option<Instant>,
}

pub struct Recovery {
    online: AtomicBool,
    interruption: AtomicU64,
    signals: Mutex<Signals>,
    quota: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            online: AtomicBool::new(true),
            interruption: AtomicU64::new(0),
            signals: Mutex::new(Signals::default()),
            quota: tokio::sync::Mutex::new(None),
        }
    }
}

impl Recovery {
    pub(crate) fn with_interruption_fence<R>(&self, operation: impl FnOnce() -> R) -> R {
        let _signals = self.signals.lock().unwrap_or_else(|e| e.into_inner());
        operation()
    }

    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::Acquire)
    }
    pub fn interruption_epoch(&self) -> u64 {
        self.interruption.load(Ordering::Acquire)
    }

    pub(crate) fn observe(&self, sample: PlatformSample, now: Instant) -> bool {
        let mut signals = self.signals.lock().unwrap_or_else(|e| e.into_inner());
        let was_online = self.online.load(Ordering::Acquire);
        let online = sample.online.unwrap_or(was_online);
        self.online.store(online, Ordering::Release);
        let (resumed, delayed) = signals
            .previous
            .map(|previous| {
                let elapsed = sample.uptime_ms.saturating_sub(previous.uptime_ms);
                let awake = sample.active_ms.saturating_sub(previous.active_ms);
                (elapsed.saturating_sub(awake) > 1_000, elapsed > 61_000)
            })
            .unwrap_or((false, false));
        signals.previous = Some(sample);
        let offline = was_online && !online;
        if offline || resumed || delayed {
            self.interruption.fetch_add(1, Ordering::AcqRel);
            signals.fresh_since = Some(now);
        }
        if !online {
            signals.pending = None;
        } else if !signals.active && (resumed || delayed || !was_online) {
            signals.pending.get_or_insert(now);
            signals.fresh_since = signals.pending;
        }
        offline
    }

    fn claim_episode(&self, now: Instant) -> Option<Instant> {
        let mut signals = self.signals.lock().unwrap_or_else(|e| e.into_inner());
        let since = signals.pending?;
        if signals.active || now.duration_since(since) < COALESCE {
            return None;
        }
        signals.pending = None;
        signals.active = true;
        Some(since)
    }

    fn finish_episode(&self) {
        self.signals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active = false;
    }

    fn fresh_since(&self) -> Option<Instant> {
        self.signals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fresh_since
    }

    async fn stop_quota(&self) {
        if let Some(task) = self.quota.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

fn set_state(controller: &AppController, state: RecoveryState) {
    crate::alerts::set_recovery(controller, state);
}

async fn interrupt_unclaimed(controller: &AppController) {
    let Some(db) = controller.ops.db.clone() else {
        return;
    };
    let _ = tokio::task::spawn_blocking(move || db.interrupt_unclaimed(Utc::now())).await;
    controller.ops.changed(
        OpsArea::Today,
        controller.sink.clone(),
        controller.runtime.clone(),
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Healthy,
    Retryable,
    Terminal,
}

async fn proxy_health(controller: &AppController, bind_available: &mut bool) -> Health {
    let intent = controller.runtime.current_proxy_intent();
    let (allow_lan, port) = controller.runtime.current_lan_target();
    let owned = {
        let guard = controller.proxy_handle.read().await;
        guard
            .as_ref()
            .is_some_and(|handle| handle.owns_listener(port, allow_lan))
    };
    if !intent.desired {
        return if owned {
            Health::Retryable
        } else {
            Health::Healthy
        };
    }
    if !owned {
        if !*bind_available {
            return Health::Terminal;
        }
        *bind_available = false;
        if controller.recover_proxy_listener(intent.epoch).await.is_err() {
            return Health::Terminal;
        }
        // Recheck ownership and latest intent after asynchronous vault/bind work.
        return Box::pin(proxy_health(controller, bind_available)).await;
    }
    let Ok(client) = crate::runtime::build_no_proxy_loopback_client(Duration::from_secs(3)) else {
        return Health::Terminal;
    };
    let result = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await;
    if !controller.runtime.is_proxy_desired() {
        return Health::Healthy;
    }
    let (latest_allow_lan, latest_port) = controller.runtime.current_lan_target();
    let still_owned = latest_allow_lan == allow_lan
        && latest_port == port
        && {
            let guard = controller.proxy_handle.read().await;
            guard
                .as_ref()
                .is_some_and(|handle| handle.owns_listener(port, allow_lan))
        };
    if !still_owned {
        return Health::Retryable;
    }
    match result {
        Ok(response) if response.status().is_success() => Health::Healthy,
        Ok(response) if response.status().is_server_error() => Health::Retryable,
        Ok(_) => Health::Terminal,
        Err(_) => Health::Retryable,
    }
}

async fn quota_report(
    controller: &Arc<AppController>,
    since: Instant,
    targets: Option<HashSet<String>>,
) -> Option<ReadReport> {
    let mut quota = controller.recovery.quota.lock().await;
    let mut changed = controller.runtime.quota_reads.subscribe();
    loop {
        if let Some(task) = quota.as_mut() {
            let _ = task.await;
            *quota = None;
        }
        let (active, report) = controller.runtime.quota_reads.snapshot();
        if active {
            let _ = changed.changed().await;
            continue;
        }
        if report
            .as_ref()
            .is_some_and(|report| report.started >= since)
        {
            return report;
        }
        let task_controller = controller.clone();
        *quota = Some(tokio::spawn(async move {
            let _ = run_quota_tick_filtered(
                &task_controller.store,
                &task_controller.runtime,
                &task_controller.locks,
                task_controller.sink.as_ref(),
                &task_controller.agy_backend,
                WorkerQuotaTickPayload {
                    tool_id: Some(ToolId::Codex),
                    account_id: None,
                    trigger: QuotaTrigger::Recovery,
                    force: false,
                    discover_models: false,
                },
                targets,
            )
            .await;
        }));
        let task = quota.as_mut().expect("created quota task");
        let _ = task.await;
        *quota = None;
        return controller
            .runtime
            .quota_reads
            .snapshot()
            .1
            .filter(|report| report.started >= since);
    }
}

async fn ready_slots(controller: &AppController, successful: &HashSet<String>) -> bool {
    let store = controller.store.clone();
    let state = tokio::task::spawn_blocking(move || store.load_state_resilient()).await;
    let Ok(Ok(state)) = state else {
        return false;
    };
    crate::runtime::eligible_codex_accounts(
        &state.state,
        &controller.runtime,
        &HashSet::new(),
        Utc::now(),
    )
    .iter()
    .any(|slot| {
        successful.contains(&slot.id) && slot.quota.as_ref().is_some_and(|q| q.error.is_none())
    })
}

fn restore_if_current(controller: &AppController, interruption: u64) -> bool {
    // Serialize the final transition with signal admission so a newer interruption wins.
    let _signals = controller
        .recovery
        .signals
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !controller.recovery.is_online() || controller.recovery.interruption_epoch() != interruption
    {
        return false;
    }
    set_state(controller, RecoveryState::Restored);
    true
}

pub(crate) async fn episode(controller: Arc<AppController>, since: Instant) {
    let mut shutdown = controller.runtime.subscribe_shutdown();
    if *shutdown.borrow() {
        return;
    }
    let interruption = controller.recovery.interruption_epoch();
    set_state(&controller, RecoveryState::Checking);
    let (lan_enabled, lan_port) = controller.runtime.current_lan_target();
    if lan_enabled {
        let scan_started_at = std::time::Instant::now();
        let ips = tokio::task::spawn_blocking(crate::win_lan::scan_active_lan_ipv4s)
            .await
            .unwrap_or_default();
        let urls_changed = controller
            .runtime
            .update_lan_scan_if_fresh(lan_port, ips, scan_started_at);
        if urls_changed {
            crate::runtime::emit_latest_snapshot_and_tray_async(
                &controller.store,
                &controller.runtime,
                controller.sink.as_ref(),
            )
            .await;
        }
    }
    let mut bind_available = true;
    let mut targets = None;
    let mut successful = HashSet::new();
    let mut proxy = Health::Retryable;
    for (attempt, wait_after) in RETRY_WAITS
        .iter()
        .copied()
        .map(Some)
        .chain(std::iter::once(None))
        .enumerate()
    {
        if *shutdown.borrow()
            || !controller.recovery.is_online()
            || controller.recovery.interruption_epoch() != interruption
        {
            break;
        }
        let started = if attempt == 0 { since } else { Instant::now() };
        let check = async {
            let intent = (
                controller.runtime.current_proxy_intent(),
                controller.runtime.current_lan_target(),
            );
            if proxy != Health::Terminal {
                proxy = proxy_health(&controller, &mut bind_available).await;
            }
            let report = quota_report(&controller, started, targets.take()).await;
            let latest = (
                controller.runtime.current_proxy_intent(),
                controller.runtime.current_lan_target(),
            );
            if intent != latest {
                proxy = proxy_health(&controller, &mut bind_available).await;
            }
            report
        };
        let timed = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            res = tokio::time::timeout(ATTEMPT_BUDGET, check) => res,
        };
        let Ok(report) = timed else {
            break;
        };
        let Some(report) = report else {
            break;
        };
        if *shutdown.borrow() || controller.recovery.interruption_epoch() != interruption {
            break;
        }
        successful.extend(report.successful);
        let retryable: HashSet<_> = report
            .retryable
            .difference(&report.terminal)
            .cloned()
            .collect();
        if controller.recovery.is_online()
            && proxy == Health::Healthy
            && ready_slots(&controller, &successful).await
            && restore_if_current(&controller, interruption)
        {
            return;
        }
        let Some(wait_after) = wait_after else {
            break;
        };
        if retryable.is_empty() && proxy != Health::Retryable {
            break;
        }
        targets = Some(retryable);
        tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(wait_after) => {}
        }
    }
    if *shutdown.borrow() {
        return;
    }
    set_state(&controller, RecoveryState::Degraded);
}

pub async fn run(controller: Arc<AppController>) {
    run_with_samples(controller, platform_sample).await;
}

async fn run_with_samples(
    controller: Arc<AppController>,
    mut sample: impl FnMut() -> PlatformSample,
) {
    let mut shutdown = controller.runtime.subscribe_shutdown();
    if *shutdown.borrow() {
        return;
    }
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut task = crate::runtime::AbortOnDrop(None);
    let mut last_report = None;
    loop {
        tokio::select! { biased; _ = shutdown.changed() => break, _ = interval.tick() => {} }
        let before = controller.recovery.interruption_epoch();
        controller.recovery.observe(sample(), Instant::now());
        if controller.recovery.interruption_epoch() != before {
            interrupt_unclaimed(&controller).await;
            set_state(
                &controller,
                if controller.recovery.is_online() {
                    RecoveryState::Checking
                } else {
                    RecoveryState::Degraded
                },
            );
        }
        if task.is_finished() {
            if let Some(done) = task.take() {
                if done.await.is_err() {
                    set_state(&controller, RecoveryState::Degraded);
                }
            }
            controller.recovery.finish_episode();
        }
        if let Some(since) = controller.recovery.claim_episode(Instant::now()) {
            let job = controller.clone();
            task = crate::runtime::AbortOnDrop(Some(tokio::spawn(episode(job, since))));
        }
        let state = *controller
            .ops
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_, report) = controller.runtime.quota_reads.snapshot();
        if state == RecoveryState::Degraded && task.0.is_none() && controller.recovery.is_online() {
            if let Some(report) = report.filter(|report| {
                last_report != Some(report.started)
                    && controller
                        .recovery
                        .fresh_since()
                        .is_some_and(|since| report.started >= since)
            }) {
                last_report = Some(report.started);
                let interruption = controller.recovery.interruption_epoch();
                let mut no_bind = false;
                if ready_slots(&controller, &report.successful).await
                    && proxy_health(&controller, &mut no_bind).await == Health::Healthy
                {
                    restore_if_current(&controller, interruption);
                }
            }
        }
    }
    task.shutdown(Duration::from_millis(500)).await;
    controller.recovery.stop_quota().await;
}

#[cfg(test)]
mod tests;
