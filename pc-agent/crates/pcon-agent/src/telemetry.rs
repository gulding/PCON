use pcon_protocol::SystemTelemetry;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Lightweight background collector for Windows CPU % (2-second rolling window) and live RAM usage.
pub struct TelemetryMonitor {
    cpu_tenths: Arc<AtomicU32>, // CPU % stored as tenths (e.g. 142 -> 14.2%)
}

impl TelemetryMonitor {
    pub fn start() -> Self {
        let cpu_tenths = Arc::new(AtomicU32::new(0));
        let cpu_ref = Arc::clone(&cpu_tenths);

        tokio::spawn(async move {
            #[cfg(windows)]
            {
                let mut prev = read_cpu_times();
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let (Some(p), Some(curr)) = (prev, read_cpu_times()) {
                        let d_idle = curr.0.saturating_sub(p.0);
                        let d_kernel = curr.1.saturating_sub(p.1);
                        let d_user = curr.2.saturating_sub(p.2);
                        // On Windows, kernel time includes idle time
                        let total = d_kernel.saturating_add(d_user);
                        let busy = total.saturating_sub(d_idle);
                        let pct = if total > 0 {
                            ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
                        } else {
                            0.0
                        };
                        cpu_ref.store((pct * 10.0).round() as u32, Ordering::Relaxed);
                        prev = Some(curr);
                    } else {
                        prev = read_cpu_times();
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = cpu_ref;
            }
        });

        Self { cpu_tenths }
    }

    pub fn snapshot(&self) -> Option<SystemTelemetry> {
        #[cfg(windows)]
        {
            let (ram_used_mb, ram_total_mb) = read_ram_mb()?;
            let cpu_percent = (self.cpu_tenths.load(Ordering::Relaxed) as f32) / 10.0;
            Some(SystemTelemetry {
                cpu_percent,
                ram_used_mb,
                ram_total_mb,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = &self.cpu_tenths;
            None
        }
    }
}

#[cfg(windows)]
fn filetime_to_u64(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[cfg(windows)]
fn read_cpu_times() -> Option<(u64, u64, u64)> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetSystemTimes;

    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).ok()?;
    }
    Some((
        filetime_to_u64(idle),
        filetime_to_u64(kernel),
        filetime_to_u64(user),
    ))
}

#[cfg(windows)]
fn read_ram_mb() -> Option<(u64, u64)> {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe {
        GlobalMemoryStatusEx(&mut mem).ok()?;
    }
    let total_mb = mem.ullTotalPhys / (1024 * 1024);
    let avail_mb = mem.ullAvailPhys / (1024 * 1024);
    let used_mb = total_mb.saturating_sub(avail_mb);
    Some((used_mb, total_mb))
}
