use crate::platform::types::PlatformSample;

pub fn platform_sample() -> PlatformSample {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::GetNetworkConnectivityHint,
        Networking::WinSock::{NetworkConnectivityLevelHintNone, NL_NETWORK_CONNECTIVITY_HINT},
        System::{
            SystemInformation::GetTickCount64, WindowsProgramming::QueryUnbiasedInterruptTime,
        },
    };
    let mut active = 0;
    let mut network = std::mem::MaybeUninit::<NL_NETWORK_CONNECTIVITY_HINT>::zeroed();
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

pub fn init_system_monitors() {}

pub fn is_sleeping() -> bool {
    false
}

pub async fn wait_for_system_event() {
    futures_util::future::pending::<()>().await;
}
