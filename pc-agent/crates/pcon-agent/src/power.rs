use anyhow::{Result, bail};
use pcon_protocol::{PendingAction, PowerAction, PowerCapabilities, now_unix_secs};
use std::sync::Arc;
use tokio::sync::{Mutex, oneshot};
use tracing::{error, info, warn};

const MAX_DELAY_SECONDS: u64 = 24 * 60 * 60;

struct ScheduledTask {
    action: PowerAction,
    execute_at_unix: i64,
    requested_by: String,
    cancel_tx: oneshot::Sender<()>,
}

pub struct PowerScheduler {
    dry_run: bool,
    pending: Arc<Mutex<Option<ScheduledTask>>>,
}

impl PowerScheduler {
    pub fn new(dry_run: bool) -> Self {
        Self {
            dry_run,
            pending: Arc::new(Mutex::new(None)),
        }
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    pub async fn pending_action(&self) -> Option<PendingAction> {
        let guard = self.pending.lock().await;
        guard.as_ref().map(|t| {
            let now = now_unix_secs();
            let remaining = (t.execute_at_unix - now).max(0) as u64;
            PendingAction {
                action: t.action,
                execute_at_unix: t.execute_at_unix,
                remaining_seconds: remaining,
                requested_by: t.requested_by.clone(),
            }
        })
    }

    pub async fn trigger(
        &self,
        action: PowerAction,
        delay_seconds: u64,
        message: Option<String>,
        requested_by: String,
    ) -> Result<(bool, String)> {
        if delay_seconds > MAX_DELAY_SECONDS {
            bail!("delay_seconds cannot exceed 86400 (24 hours)");
        }

        if action == PowerAction::CancelShutdown {
            let mut guard = self.pending.lock().await;
            let had_scheduled = if let Some(prev) = guard.take() {
                let _ = prev.cancel_tx.send(());
                true
            } else {
                false
            };
            drop(guard);

            let os_detail = execute_power_action_now(
                PowerAction::CancelShutdown,
                None,
                self.dry_run,
            )?;

            let detail = if had_scheduled {
                format!("Cancelled scheduled PCON power timer ({os_detail})")
            } else {
                os_detail
            };
            return Ok((false, detail));
        }

        // Replace any existing timer when scheduling a new action
        if let Some(prev) = self.pending.lock().await.take() {
            let _ = prev.cancel_tx.send(());
        }

        if delay_seconds == 0 {
            let dry_run = self.dry_run;
            if dry_run {
                let detail = execute_power_action_now(action, message.as_deref(), true)?;
                return Ok((false, detail));
            }

            // Execute shortly after returning HTTP 200 so the phone receives confirmation cleanly.
            // Uses spawn_blocking because Win32 calls like SetSuspendState block until system wake.
            let msg_clone = message.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                let res = tokio::task::spawn_blocking(move || {
                    execute_power_action_now(action, msg_clone.as_deref(), false)
                })
                .await;
                match res {
                    Ok(Err(err)) => error!(?action, %err, "power action execution failed"),
                    Err(join_err) => error!(?action, %join_err, "power action task panicked"),
                    Ok(Ok(_)) => {}
                }
            });

            return Ok((
                false,
                format!("Executing '{}' now", action.as_str()),
            ));
        }

        let execute_at_unix = now_unix_secs() + delay_seconds as i64;
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();

        {
            let mut guard = self.pending.lock().await;
            *guard = Some(ScheduledTask {
                action,
                execute_at_unix,
                requested_by: requested_by.clone(),
                cancel_tx,
            });
        }

        let pending_ref = Arc::clone(&self.pending);
        let dry_run = self.dry_run;
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(delay_seconds)) => {
                    {
                        let mut guard = pending_ref.lock().await;
                        // Only clear if this scheduled task is still the active one
                        if guard.as_ref().is_some_and(|t| t.execute_at_unix == execute_at_unix && t.action == action) {
                            *guard = None;
                        }
                    }
                    info!(?action, %requested_by, "scheduled power timer fired");
                    let res = tokio::task::spawn_blocking(move || {
                        execute_power_action_now(action, message.as_deref(), dry_run)
                    })
                    .await;
                    match res {
                        Ok(Err(err)) => error!(?action, %err, "scheduled power action failed"),
                        Err(join_err) => error!(?action, %join_err, "scheduled power task panicked"),
                        Ok(Ok(_)) => {}
                    }
                }
                _ = cancel_rx => {
                    info!(?action, "scheduled power timer cancelled");
                }
            }
        });

        Ok((
            true,
            format!(
                "Scheduled '{}' in {} seconds",
                action.as_str(),
                delay_seconds
            ),
        ))
    }
}

pub fn detect_capabilities(dry_run: bool) -> PowerCapabilities {
    #[cfg(windows)]
    {
        use windows::Win32::System::Power::{IsPwrHibernateAllowed, IsPwrSuspendAllowed};
        let sleep = unsafe { IsPwrSuspendAllowed().as_bool() };
        let hibernate = unsafe { IsPwrHibernateAllowed().as_bool() };
        PowerCapabilities {
            sleep,
            hibernate,
            uefi_restart: true,
            dry_run,
        }
    }

    #[cfg(not(windows))]
    {
        PowerCapabilities {
            sleep: false,
            hibernate: false,
            uefi_restart: false,
            dry_run,
        }
    }
}

pub fn system_uptime_seconds() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::GetTickCount64;
        unsafe { GetTickCount64() / 1000 }
    }

    #[cfg(not(windows))]
    {
        0
    }
}

pub fn execute_power_action_now(
    action: PowerAction,
    message: Option<&str>,
    dry_run: bool,
) -> Result<String> {
    if dry_run {
        let msg = format!("[DRY-RUN] Would execute '{}'", action.as_str());
        info!("{msg}");
        return Ok(msg);
    }

    #[cfg(windows)]
    {
        windows_impl::execute(action, message)
    }

    #[cfg(not(windows))]
    {
        let _ = message;
        bail!("power control is only implemented for Windows (run with --dry-run on non-Windows)")
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::process::Command;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        SE_SHUTDOWN_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Power::SetSuspendState;
    use windows::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTSDisconnectSession, WTSGetActiveConsoleSessionId,
    };
    use windows::Win32::System::Shutdown::{
        AbortSystemShutdownW, InitiateSystemShutdownExW, LockWorkStation,
        SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION, SHTDN_REASON_MINOR_OTHER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PCWSTR;

    fn enable_shutdown_privilege() -> Result<()> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )?;

            let mut luid = LUID::default();
            let lookup_res = LookupPrivilegeValueW(PCWSTR::null(), SE_SHUTDOWN_NAME, &mut luid);
            if let Err(e) = lookup_res {
                let _ = CloseHandle(token);
                return Err(e.into());
            }

            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };

            let adjust_res = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
            let _ = CloseHandle(token);
            adjust_res?;
            Ok(())
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn execute(action: PowerAction, message: Option<&str>) -> Result<String> {
        let reason = SHTDN_REASON_MAJOR_APPLICATION
            | SHTDN_REASON_MINOR_OTHER
            | SHTDN_REASON_FLAG_PLANNED;

        match action {
            PowerAction::Shutdown | PowerAction::ForceShutdown | PowerAction::Restart => {
                enable_shutdown_privilege()?;
                let force = matches!(action, PowerAction::ForceShutdown);
                let reboot = matches!(action, PowerAction::Restart);
                let note = message.unwrap_or("Power action initiated via PCON");
                let wide_msg = to_wide_null(note);
                unsafe {
                    InitiateSystemShutdownExW(
                        PCWSTR::null(),
                        PCWSTR(wide_msg.as_ptr()),
                        0,
                        force,
                        reboot,
                        reason,
                    )?;
                }
                Ok(format!("Initiated '{}'", action.as_str()))
            }
            PowerAction::RestartUefi => {
                // Uses hardcoded System32 path and fixed arguments — zero user input passed to process.
                let status = Command::new(r"C:\Windows\System32\shutdown.exe")
                    .args(["/r", "/fw", "/t", "0"])
                    .status()?;
                if !status.success() {
                    bail!(
                        "UEFI restart failed (requires elevated/Windows Service privileges; exit={status})"
                    );
                }
                Ok("Initiated restart into UEFI firmware".to_string())
            }
            PowerAction::Sleep => {
                enable_shutdown_privilege()?;
                let ok = unsafe { SetSuspendState(false, false, false) };
                if !ok.as_bool() {
                    bail!("SetSuspendState(Sleep) failed");
                }
                Ok("System entering Sleep".to_string())
            }
            PowerAction::Hibernate => {
                enable_shutdown_privilege()?;
                let ok = unsafe { SetSuspendState(true, false, false) };
                if !ok.as_bool() {
                    bail!("SetSuspendState(Hibernate) failed (ensure Hibernate is enabled in Windows)");
                }
                Ok("System entering Hibernate".to_string())
            }
            PowerAction::Lock => {
                // Works when running in interactive user session; falls back to WTSDisconnectSession in Session 0 Service.
                let locked = unsafe { LockWorkStation() };
                if locked.is_ok() {
                    return Ok("Workstation locked".to_string());
                }
                warn!("LockWorkStation failed (likely Session 0 service); disconnecting active console session");
                let session_id = unsafe { WTSGetActiveConsoleSessionId() };
                if session_id == u32::MAX {
                    return Ok("No active console session to lock".to_string());
                }
                unsafe {
                    WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, session_id, false)?;
                }
                Ok("Active console session locked (disconnected to lock screen)".to_string())
            }
            PowerAction::CancelShutdown => {
                enable_shutdown_privilege()?;
                let res = unsafe { AbortSystemShutdownW(PCWSTR::null()) };
                match res {
                    Ok(()) => Ok("Aborted pending Windows shutdown".to_string()),
                    Err(_) => Ok("No OS-level Windows shutdown was in progress".to_string()),
                }
            }
        }
    }
}
