use pcon_protocol::SystemTelemetry;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(windows)]
struct CpuSample {
    idle: u64,
    kernel: u64,
    user: u64,
    at: Instant,
    last_pct: f32,
}

/// Zero-idle-overhead telemetry collector: runs NO background loop when the phone app is closed.
/// Computes Windows CPU % on demand from `GetSystemTimes` deltas and reads live RAM via `GlobalMemoryStatusEx`.
pub struct TelemetryMonitor {
    #[cfg(windows)]
    prev_cpu: Mutex<Option<CpuSample>>,
}

impl TelemetryMonitor {
    pub fn start() -> Self {
        #[cfg(windows)]
        {
            let initial = read_cpu_times().map(|(idle, kernel, user)| CpuSample {
                idle,
                kernel,
                user,
                at: Instant::now(),
                last_pct: 0.0,
            });
            Self {
                prev_cpu: Mutex::new(initial),
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }

    pub async fn snapshot(&self) -> Option<SystemTelemetry> {
        #[cfg(windows)]
        {
            let (ram_used_mb, ram_total_mb) = read_ram_mb()?;
            let cpu_percent = self.sample_cpu_percent().await;
            Some(SystemTelemetry {
                cpu_percent,
                ram_used_mb,
                ram_total_mb,
            })
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    #[cfg(windows)]
    async fn sample_cpu_percent(&self) -> f32 {
        const MIN_SAMPLE_GAP: Duration = Duration::from_millis(400);
        const MAX_FRESH_GAP: Duration = Duration::from_secs(15);
        const COLD_SAMPLE_WINDOW: Duration = Duration::from_millis(150);

        let now = Instant::now();
        let need_cold_sample = {
            let mut guard = self.prev_cpu.lock().unwrap_or_else(|e| e.into_inner());
            match (guard.as_mut(), read_cpu_times()) {
                (Some(prev), Some((idle, kernel, user))) => {
                    let elapsed = now.saturating_duration_since(prev.at);
                    if elapsed < MIN_SAMPLE_GAP {
                        // Rapid back-to-back poll: reuse recent percentage without extra syscalls/sleep
                        return prev.last_pct;
                    }
                    if elapsed <= MAX_FRESH_GAP {
                        let pct = compute_cpu_pct(
                            (prev.idle, prev.kernel, prev.user),
                            (idle, kernel, user),
                        );
                        prev.idle = idle;
                        prev.kernel = kernel;
                        prev.user = user;
                        prev.at = now;
                        prev.last_pct = pct;
                        return pct;
                    }
                    // Stale sample (>15s idle): seed a fresh baseline and take a short live window
                    prev.idle = idle;
                    prev.kernel = kernel;
                    prev.user = user;
                    prev.at = now;
                    true
                }
                (None, Some((idle, kernel, user))) => {
                    *guard = Some(CpuSample {
                        idle,
                        kernel,
                        user,
                        at: now,
                        last_pct: 0.0,
                    });
                    true
                }
                _ => return 0.0,
            }
        };

        if !need_cold_sample {
            return 0.0;
        }

        // Brief non-blocking window only on the very first poll after long idle so CPU % is live
        tokio::time::sleep(COLD_SAMPLE_WINDOW).await;
        let Some((idle2, kernel2, user2)) = read_cpu_times() else {
            return 0.0;
        };

        let mut guard = self.prev_cpu.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.as_mut() {
            let pct = compute_cpu_pct((prev.idle, prev.kernel, prev.user), (idle2, kernel2, user2));
            prev.idle = idle2;
            prev.kernel = kernel2;
            prev.user = user2;
            prev.at = Instant::now();
            prev.last_pct = pct;
            pct
        } else {
            0.0
        }
    }
}

#[cfg(windows)]
fn compute_cpu_pct(prev: (u64, u64, u64), curr: (u64, u64, u64)) -> f32 {
    let d_idle = curr.0.saturating_sub(prev.0);
    let d_kernel = curr.1.saturating_sub(prev.1);
    let d_user = curr.2.saturating_sub(prev.2);
    // On Windows, kernel time includes idle time
    let total = d_kernel.saturating_add(d_user);
    let busy = total.saturating_sub(d_idle);
    if total == 0 {
        return 0.0;
    }
    let pct = ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
    ((pct * 10.0).round() / 10.0) as f32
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
