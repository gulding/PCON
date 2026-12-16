#[cfg(windows)]
pub mod win_service {
    use crate::config::service_data_dir;
    use anyhow::{Context, Result, bail};
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::OnceLock;
    use std::time::Duration;
    use tracing::{error, info};
    use windows_service::define_windows_service;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    pub const SERVICE_NAME: &str = "PCONAgent";
    pub const SERVICE_DISPLAY_NAME: &str = "PCON Remote Power Agent";
    pub const SERVICE_DESCRIPTION: &str =
        "Authenticated LAN/WAN remote power control service for PCON (Shutdown, Restart, Sleep, Hibernate, Lock).";

    #[derive(Clone)]
    pub struct ServiceRunArgs {
        pub data_dir: PathBuf,
        pub port: Option<u16>,
        pub dry_run: bool,
        pub no_mdns: bool,
    }

    static SERVICE_ARGS: OnceLock<ServiceRunArgs> = OnceLock::new();

    pub fn run_as_service(args: ServiceRunArgs) -> Result<()> {
        let _ = SERVICE_ARGS.set(args);
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("failed to start Windows Service dispatcher (run via SCM, or use `pcon-agent run`)")?;
        Ok(())
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_service_inner() {
            error!(%err, "PCONAgent Windows service exited with error");
        }
    }

    fn run_service_inner() -> Result<()> {
        let args = SERVICE_ARGS.get().cloned().unwrap_or(ServiceRunArgs {
            data_dir: service_data_dir(),
            port: None,
            dry_run: false,
            no_mdns: false,
        });

        let shutdown_handle = axum_server::Handle::new();
        let handler_shutdown = shutdown_handle.clone();

        let status_handle =
            service_control_handler::register(SERVICE_NAME, move |control_event| match control_event
            {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    handler_shutdown.graceful_shutdown(Some(Duration::from_secs(3)));
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let rt = tokio::runtime::Runtime::new()?;
        let res = rt.block_on(crate::run_agent_server(
            Some(args.data_dir),
            args.port,
            args.dry_run,
            false,
            args.no_mdns,
            Some(shutdown_handle),
        ));

        let exit_code = match &res {
            Ok(()) => ServiceExitCode::Win32(0),
            Err(_) => ServiceExitCode::Win32(1),
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        res
    }

    pub fn install_service(port: u16, dry_run: bool) -> Result<()> {
        let exe_path = std::env::current_exe()?;
        let data_dir = service_data_dir();
        std::fs::create_dir_all(&data_dir)?;

        let mut launch_arguments = vec![
            OsString::from("service"),
            OsString::from("--data-dir"),
            data_dir.as_os_str().to_os_string(),
            OsString::from("--port"),
            OsString::from(port.to_string()),
        ];
        if dry_run {
            launch_arguments.push(OsString::from("--dry-run"));
        }

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("failed to open Windows Service Control Manager (run as Administrator)")?;

        let service_info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path,
            launch_arguments,
            dependencies: vec![],
            account_name: None, // LocalSystem (has SE_SHUTDOWN_NAME and runs before login)
            account_password: None,
        };

        let service = manager
            .create_service(&service_info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
            .context("failed to create Windows Service (if already installed, run `pcon-agent uninstall` first)")?;

        let _ = service.set_description(SERVICE_DESCRIPTION);

        // Configure automatic restart on unexpected failure (5s -> 15s -> 30s)
        let failure_actions = ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(15),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(30),
                },
            ]),
        };
        let _ = service.update_failure_actions(failure_actions);
        let _ = service.set_failure_actions_on_non_crash_failures(true);

        // Configure Private-network Windows Firewall rule (never exposed on Public Wi-Fi)
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=PCON Agent",
            ])
            .output();

        let fw_status = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=PCON Agent",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &format!("localport={port}"),
                "profile=private",
            ])
            .status();

        match fw_status {
            Ok(s) if s.success() => info!(port, "configured Windows Firewall rule (Private profile)"),
            _ => println!("Note: could not add Windows Firewall rule automatically; allow TCP port {port} on Private networks."),
        }

        // Harden %ProgramData%\PCON directory ACLs to SYSTEM + Administrators only
        let _ = Command::new("icacls")
            .args([
                data_dir.to_string_lossy().as_ref(),
                "/inheritance:r",
                "/grant:r",
                "SYSTEM:(OI)(CI)F",
                "/grant:r",
                "Administrators:(OI)(CI)F",
            ])
            .output();

        service.start(&[OsString::new()][..0])?;
        println!(
            "Installed and started Windows Service '{SERVICE_NAME}' (data dir: {}, port: {port}).",
            data_dir.display()
        );
        Ok(())
    }

    pub fn uninstall_service() -> Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("failed to open Windows Service Control Manager (run as Administrator)")?;

        let service = manager
            .open_service(
                SERVICE_NAME,
                ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
            )
            .context("PCONAgent service is not installed")?;

        let _ = service.stop();
        for _ in 0..20 {
            if let Ok(st) = service.query_status()
                && st.current_state == ServiceState::Stopped
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        service.delete()?;

        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=PCON Agent",
            ])
            .output();

        println!("Uninstalled Windows Service '{SERVICE_NAME}' and removed firewall rule.");
        Ok(())
    }

    #[allow(dead_code)]
    fn _ensure_bail_used() -> Result<()> {
        bail!("unused")
    }
}
