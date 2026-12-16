mod config;
mod mdns;
mod netinfo;
mod power;
mod security;
mod server;
mod service;
mod telemetry;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use config::{
    load_or_create_config, load_or_generate_tls, read_local_admin_token, resolve_data_dir,
    write_local_admin_token,
};
use mdns::MdnsAdvertiser;
use netinfo::detect_network_info;
use pcon_protocol::{
    DEFAULT_AGENT_PORT, DeviceListResponse, HEADER_LOCAL_ADMIN, LocalPairingStatusResponse,
    LocalStartPairingResponse, PairingQrPayload, parse_mac, send_magic_packet,
};
use power::PowerScheduler;
use qrcode::QrCode;
use qrcode::render::unicode;
use security::{AuthRateLimiter, PairedDeviceStore, PairingManager};
use server::{AppState, run_https_server};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

#[derive(Parser)]
#[command(name = "pcon-agent", version, about = "PCON Windows remote power control agent")]
struct Cli {
    /// Override data directory (defaults to %ProgramData%\PCON if installed, else %LOCALAPPDATA%\PCON)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run PCON agent in the foreground (great for testing or non-admin use)
    Run {
        #[arg(long)]
        port: Option<u16>,
        /// Log power actions without actually turning off/sleeping your PC
        #[arg(long)]
        dry_run: bool,
        /// Immediately open a 60-second pairing window and print QR code on startup
        #[arg(long)]
        pair_on_start: bool,
        /// Disable mDNS LAN auto-discovery advertisement
        #[arg(long)]
        no_mdns: bool,
    },
    /// Internal entrypoint used by Windows Service Control Manager
    Service {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_mdns: bool,
    },
    /// Open a 60-second pairing window on the running agent and display the QR code
    Pair {
        #[arg(long)]
        port: Option<u16>,
    },
    /// Manage paired mobile devices
    Devices {
        #[command(subcommand)]
        action: DeviceCommands,
    },
    /// Show detected LAN/WAN network info, MAC address, and TLS cert fingerprint
    Info,
    /// Install and start PCON as a Windows Service (requires Administrator)
    Install {
        #[arg(long, default_value_t = DEFAULT_AGENT_PORT)]
        port: u16,
        #[arg(long)]
        dry_run: bool,
    },
    /// Stop and remove the PCON Windows Service (requires Administrator)
    Uninstall,
    /// Send a Wake-on-LAN Magic Packet directly from the command line
    Wol {
        mac: String,
        #[arg(long, default_value = "255.255.255.255")]
        broadcast: Ipv4Addr,
        #[arg(long, default_value_t = 9)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum DeviceCommands {
    /// List paired phones
    List {
        #[arg(long)]
        port: Option<u16>,
    },
    /// Revoke a paired phone by device ID
    Revoke {
        device_id: String,
        #[arg(long)]
        port: Option<u16>,
    },
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .try_init();
}

/// Writes Windows Service logs to `<data_dir>\pcon-agent.log` (rotating when > 2 MB) since Session 0 has no console.
fn init_service_file_logging(data_dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(data_dir);
    let log_path = data_dir.join("pcon-agent.log");
    if let Ok(meta) = std::fs::metadata(&log_path)
        && meta.len() > 2 * 1024 * 1024
    {
        let backup = data_dir.join("pcon-agent.log.old");
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::rename(&log_path, &backup);
    }

    if let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .try_init();
    } else {
        init_tracing();
    }
}

fn render_qr_to_terminal(payload: &PairingQrPayload) -> Result<()> {
    let json = serde_json::to_string(payload)?;
    let code = QrCode::new(json.as_bytes()).context("failed to encode pairing QR")?;
    let rendered = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();

    println!("\n=== Scan this QR code in the PCON Android app (valid for 60 seconds) ===\n");
    println!("{rendered}");
    println!("PC Name   : {}", payload.name);
    println!("LAN Host  : {}:{}", payload.host, payload.port);
    if let Some(wan) = &payload.wan {
        println!("WAN Host  : {wan}:{}", payload.port);
    }
    println!("MAC       : {}", payload.mac);
    println!("Broadcast : {}", payload.bcast);
    println!("Cert Pin  : {}...", &payload.fp[..16]);
    println!("\nManual paste fallback (if terminal font distorts QR):");
    println!("{json}\n");
    Ok(())
}

pub async fn run_agent_server(
    data_dir_override: Option<PathBuf>,
    port_override: Option<u16>,
    dry_run: bool,
    pair_on_start: bool,
    no_mdns: bool,
    external_handle: Option<axum_server::Handle>,
) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, port_override)?;
    let tls = load_or_generate_tls(&data_dir, &cfg.pc_name)?;
    let local_admin_token = write_local_admin_token(&data_dir)?;
    let devices = PairedDeviceStore::load(&data_dir)?;
    let net = detect_network_info(&cfg);

    let state = Arc::new(AppState {
        config: cfg.clone(),
        tls_fingerprint: tls.fingerprint_sha256.clone(),
        local_admin_token,
        devices,
        pairing: PairingManager::new(),
        replay_guard: pcon_protocol::ReplayGuard::new(),
        rate_limiter: AuthRateLimiter::new(),
        scheduler: PowerScheduler::new(dry_run),
        telemetry: telemetry::TelemetryMonitor::start(),
    });

    let _mdns_guard = if !no_mdns {
        Some(MdnsAdvertiser::start(
            &cfg.pc_name,
            &net.lan_ip,
            cfg.port,
            &net.mac,
        ))
    } else {
        None
    };

    if pair_on_start {
        let (tok, _) = state.pairing.start_session();
        let qr = state.build_qr_payload(tok);
        let _ = render_qr_to_terminal(&qr);
    }

    let handle = external_handle.unwrap_or_else(|| {
        let h = axum_server::Handle::new();
        let ctrlc_handle = h.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("Ctrl+C received, shutting down PCON agent...");
                ctrlc_handle.graceful_shutdown(Some(Duration::from_secs(3)));
            }
        });
        h
    });

    info!(
        pc_name = %cfg.pc_name,
        lan_ip = %net.lan_ip,
        wan_host = ?net.wan_host,
        mac = %net.mac,
        port = cfg.port,
        dry_run,
        data_dir = %data_dir.display(),
        "starting PCON agent"
    );

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], cfg.port));
    run_https_server(state, tls.cert_path, tls.key_path, bind_addr, handle).await
}

fn local_https_client() -> Result<reqwest::Client> {
    // Only used on 127.0.0.1 alongside the local_admin.token secret file.
    Ok(reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        .build()?)
}

async fn cli_pair(data_dir_override: Option<PathBuf>, port_override: Option<u16>) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, port_override)?;
    let admin_token = read_local_admin_token(&data_dir)?;
    let client = local_https_client()?;
    let base = format!("https://127.0.0.1:{}", cfg.port);

    let resp = client
        .post(format!("{base}/api/v1/local/pair/start"))
        .header(HEADER_LOCAL_ADMIN, &admin_token)
        .send()
        .await
        .context("failed to reach local pcon-agent (make sure it is running)")?;

    if !resp.status().is_success() {
        bail!("agent rejected local pair request: {}", resp.status());
    }

    let started: LocalStartPairingResponse = resp.json().await?;
    render_qr_to_terminal(&started.qr_payload)?;

    println!("Waiting for phone to scan and pair...");
    for _ in 0..started.expires_in_seconds {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st_resp = client
            .get(format!("{base}/api/v1/local/pair/status"))
            .header(HEADER_LOCAL_ADMIN, &admin_token)
            .send()
            .await?;
        if st_resp.status().is_success() {
            let st: LocalPairingStatusResponse = st_resp.json().await?;
            if let Some(dev) = st.paired_device {
                println!(
                    "Paired successfully with '{}' (device_id: {})!",
                    dev.device_name, dev.device_id
                );
                return Ok(());
            }
            if !st.active {
                break;
            }
        }
    }

    println!("Pairing window expired without a phone connecting.");
    Ok(())
}

async fn cli_devices_list(
    data_dir_override: Option<PathBuf>,
    port_override: Option<u16>,
) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, port_override)?;

    // Try live agent first, fallback to reading paired_devices.json directly
    let list = if let Ok(admin_token) = read_local_admin_token(&data_dir) {
        let client = local_https_client()?;
        let url = format!("https://127.0.0.1:{}/api/v1/local/devices", cfg.port);
        match client
            .get(url)
            .header(HEADER_LOCAL_ADMIN, &admin_token)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => resp.json::<DeviceListResponse>().await?.devices,
            _ => PairedDeviceStore::load(&data_dir)?.list(),
        }
    } else {
        PairedDeviceStore::load(&data_dir)?.list()
    };

    if list.is_empty() {
        println!("No paired devices found.");
    } else {
        println!("Paired devices ({}):", list.len());
        for d in list {
            println!(
                "  - {} | id={} | paired_at={} | last_seen={:?}",
                d.device_name, d.device_id, d.paired_at_unix, d.last_seen_unix
            );
        }
    }
    Ok(())
}

async fn cli_devices_revoke(
    data_dir_override: Option<PathBuf>,
    port_override: Option<u16>,
    device_id: String,
) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, port_override)?;

    if let Ok(admin_token) = read_local_admin_token(&data_dir) {
        let client = local_https_client()?;
        let url = format!(
            "https://127.0.0.1:{}/api/v1/local/devices/{}",
            cfg.port, device_id
        );
        if let Ok(resp) = client
            .delete(url)
            .header(HEADER_LOCAL_ADMIN, &admin_token)
            .send()
            .await
        {
            if resp.status().is_success() {
                println!("Revoked device '{device_id}' in running agent.");
                return Ok(());
            }
        }
    }

    let store = PairedDeviceStore::load(&data_dir)?;
    if store.revoke(&device_id)? {
        println!("Revoked device '{device_id}' from disk store.");
    } else {
        println!("Device ID '{device_id}' not found.");
    }
    Ok(())
}

fn cli_info(data_dir_override: Option<PathBuf>) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, None)?;
    let tls = load_or_generate_tls(&data_dir, &cfg.pc_name)?;
    let net = detect_network_info(&cfg);
    let caps = power::detect_capabilities(false);

    println!("PCON Agent Info");
    println!("  Data Dir    : {}", data_dir.display());
    println!("  PC Name     : {}", cfg.pc_name);
    println!("  Port        : {}", cfg.port);
    println!("  LAN IP      : {}", net.lan_ip);
    println!("  Broadcast   : {}", net.broadcast);
    println!("  MAC Address : {}", net.mac);
    println!(
        "  Tailscale   : {}",
        net.wan_host.as_deref().unwrap_or("Not detected")
    );
    println!("  TLS Cert FP : {}", tls.fingerprint_sha256);
    println!(
        "  Power Caps  : sleep={}, hibernate={}, uefi_restart={}",
        caps.sleep, caps.hibernate, caps.uefi_restart
    );
    Ok(())
}

fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();

    match &cli.command {
        Commands::Service { .. } => {
            let data_dir = cli
                .data_dir
                .clone()
                .unwrap_or_else(config::service_data_dir);
            init_service_file_logging(&data_dir);
        }
        _ => init_tracing(),
    }

    match cli.command {
        Commands::Service {
            port,
            dry_run,
            no_mdns,
        } => {
            #[cfg(windows)]
            {
                let data_dir = cli
                    .data_dir
                    .unwrap_or_else(config::service_data_dir);
                service::win_service::run_as_service(service::win_service::ServiceRunArgs {
                    data_dir,
                    port,
                    dry_run,
                    no_mdns,
                })
            }
            #[cfg(not(windows))]
            {
                let _ = (port, dry_run, no_mdns);
                bail!("Windows Service mode is only supported on Windows")
            }
        }
        Commands::Install { port, dry_run } => {
            #[cfg(windows)]
            {
                service::win_service::install_service(port, dry_run)
            }
            #[cfg(not(windows))]
            {
                let _ = (port, dry_run);
                bail!("install is only supported on Windows")
            }
        }
        Commands::Uninstall => {
            #[cfg(windows)]
            {
                service::win_service::uninstall_service()
            }
            #[cfg(not(windows))]
            {
                bail!("uninstall is only supported on Windows")
            }
        }
        Commands::Info => cli_info(cli.data_dir),
        Commands::Wol {
            mac,
            broadcast,
            port,
        } => {
            let mac_bytes = parse_mac(&mac)?;
            send_magic_packet(mac_bytes, broadcast, port)?;
            println!(
                "Sent Wake-on-LAN Magic Packet to {} via {}:{}",
                pcon_protocol::format_mac(&mac_bytes),
                broadcast,
                port
            );
            Ok(())
        }
        Commands::Run {
            port,
            dry_run,
            pair_on_start,
            no_mdns,
        } => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_agent_server(
                cli.data_dir,
                port,
                dry_run,
                pair_on_start,
                no_mdns,
                None,
            ))
        }
        Commands::Pair { port } => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(cli_pair(cli.data_dir, port))
        }
        Commands::Devices { action } => {
            let rt = tokio::runtime::Runtime::new()?;
            match action {
                DeviceCommands::List { port } => rt.block_on(cli_devices_list(cli.data_dir, port)),
                DeviceCommands::Revoke { device_id, port } => {
                    rt.block_on(cli_devices_revoke(cli.data_dir, port, device_id))
                }
            }
        }
    }
}
