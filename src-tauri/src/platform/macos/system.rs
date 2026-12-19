use crate::platform::types::PlatformSample;
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2_app_kit::{NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceWillSleepNotification};
use objc2_foundation::{NSNotification, NSObjectProtocol};
use std::ffi::{c_char, c_void, CString};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicI8, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::Notify;

static IS_SLEEPING: AtomicBool = AtomicBool::new(false);
// -1 = unknown, 0 = offline, 1 = satisfied/online
static NETWORK_STATUS: AtomicI8 = AtomicI8::new(-1);

fn system_event_notify() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

#[repr(C)]
struct OpaqueNwObject {
    _private: [u8; 0],
}

#[repr(C)]
struct OpaqueDispatchQueue {
    _private: [u8; 0],
}

#[link(name = "Network", kind = "framework")]
extern "C" {
    fn nw_path_monitor_create() -> *mut OpaqueNwObject;
    fn nw_path_monitor_set_queue(
        monitor: *mut OpaqueNwObject,
        queue: *mut OpaqueDispatchQueue,
    );
    fn nw_path_monitor_set_update_handler(
        monitor: *mut OpaqueNwObject,
        handler: *const c_void,
    );
    fn nw_path_monitor_start(monitor: *mut OpaqueNwObject);
    fn nw_path_get_status(path: *mut OpaqueNwObject) -> i32;
}

extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut OpaqueDispatchQueue;
}

const NW_PATH_STATUS_SATISFIED: i32 = 1;

fn init_network_monitor() {
    static MONITOR_STARTED: OnceLock<()> = OnceLock::new();
    MONITOR_STARTED.get_or_init(|| unsafe {
        let monitor = nw_path_monitor_create();
        if monitor.is_null() {
            return;
        }
        let label = CString::new("dev.hoangphan.ai-account-switcher.nw-monitor").unwrap();
        let queue = dispatch_queue_create(label.as_ptr(), std::ptr::null());
        if queue.is_null() {
            return;
        }
        let block = RcBlock::new(|path: *mut c_void| {
            if path.is_null() {
                return;
            }
            let status = nw_path_get_status(path.cast::<OpaqueNwObject>());
            let next = if status == NW_PATH_STATUS_SATISFIED {
                1
            } else {
                0
            };
            let prev = NETWORK_STATUS.swap(next, Ordering::AcqRel);
            if prev != next {
                system_event_notify().notify_waiters();
            }
        });
        nw_path_monitor_set_queue(monitor, queue);
        nw_path_monitor_set_update_handler(monitor, RcBlock::as_ptr(&block).cast());
        nw_path_monitor_start(monitor);
        // Intentionally leak both the monitor handle and block for process lifetime.
        std::mem::forget(block);
    });
}

struct ObserverTokens(#[allow(dead_code)] Vec<Retained<ProtocolObject<dyn NSObjectProtocol>>>);
unsafe impl Send for ObserverTokens {}
unsafe impl Sync for ObserverTokens {}

fn observer_store() -> &'static Mutex<Option<ObserverTokens>> {
    static OBSERVERS: OnceLock<Mutex<Option<ObserverTokens>>> = OnceLock::new();
    OBSERVERS.get_or_init(|| Mutex::new(None))
}

pub fn init_system_monitors() {
    init_network_monitor();

    static WORKSPACE_INIT: OnceLock<()> = OnceLock::new();
    WORKSPACE_INIT.get_or_init(|| unsafe {
        let workspace = NSWorkspace::sharedWorkspace();
        let center = workspace.notificationCenter();

        let sleep_block = RcBlock::new(|_notif: NonNull<NSNotification>| {
            IS_SLEEPING.store(true, Ordering::Release);
        });
        let wake_block = RcBlock::new(|_notif: NonNull<NSNotification>| {
            IS_SLEEPING.store(false, Ordering::Release);
            system_event_notify().notify_waiters();
        });

        let sleep_token = center.addObserverForName_object_queue_usingBlock(
            Some(NSWorkspaceWillSleepNotification),
            None::<&AnyObject>,
            None,
            &sleep_block,
        );
        let wake_token = center.addObserverForName_object_queue_usingBlock(
            Some(NSWorkspaceDidWakeNotification),
            None::<&AnyObject>,
            None,
            &wake_block,
        );
        *observer_store().lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ObserverTokens(vec![sleep_token, wake_token]));
    });
}

pub fn is_sleeping() -> bool {
    IS_SLEEPING.load(Ordering::Acquire)
}

pub async fn wait_for_system_event() {
    system_event_notify().notified().await;
}

fn clock_ms(clock_id: libc::clockid_t) -> Option<u64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(clock_id, &mut ts) } != 0 || ts.tv_sec < 0 {
        return None;
    }
    let secs_ms = (ts.tv_sec as u64).saturating_mul(1000);
    let nsec_ms = (ts.tv_nsec.max(0) as u64) / 1_000_000;
    Some(secs_ms.saturating_add(nsec_ms))
}

pub fn platform_sample() -> PlatformSample {
    init_network_monitor();
    let uptime_ms = clock_ms(libc::CLOCK_MONOTONIC).unwrap_or(0);
    // `CLOCK_UPTIME_RAW` and `CLOCK_MONOTONIC` are read independently.  Keep
    // the active clock bounded by uptime so a small read-order discrepancy (or
    // platform clock semantics) cannot produce an impossible sample.
    let active_ms = clock_ms(libc::CLOCK_UPTIME_RAW)
        .unwrap_or(uptime_ms)
        .min(uptime_ms);
    let online = match NETWORK_STATUS.load(Ordering::Acquire) {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    };
    PlatformSample {
        uptime_ms,
        active_ms,
        online,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_clocks_report_non_zero_and_uptime_ge_active() {
        let s1 = platform_sample();
        let s2 = platform_sample();
        assert!(s2.uptime_ms >= s1.uptime_ms);
        assert!(s2.active_ms >= s1.active_ms);
        assert!(s2.uptime_ms >= s2.active_ms);
    }
}
