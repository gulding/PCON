mod config;
mod mdns;
mod netinfo;
mod power;
mod relay;
mod security;
mod server;
mod service;
mod telemetry;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use config::{
    RelayAgentConfig, load_or_create_config, load_or_generate_tls, read_local_admin_token,
    resolve_data_dir, save_config, write_local_admin_token,
};
use mdns::MdnsAdvertiser;
use netinfo::detect_network_info;
use pcon_protocol::{
    DEFAULT_AGENT_PORT, DeviceListResponse, HEADER_LOCAL_ADMIN, LocalPairingStatusResponse,
    LocalStartPairingResponse, PairingQrPayload, derive_relay_token, parse_mac, random_hex_token,
    send_magic_packet,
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
    /// Configure the zero-trust E2EE Cloudflare Workers WAN relay
    Relay {
        #[command(subcommand)]
        action: RelayCommands,
    },
    /// Show detected LAN/WAN network info, MAC address, and TLS cert fingerprint
    Info,
    /// Install and start PCON as a Windows Service using an ACL-locked binary in %ProgramData%\PCON (requires Administrator)
    Install {
        #[arg(long, default_value_t = DEFAULT_AGENT_PORT)]
        port: u16,
        #[arg(long)]
        dry_run: bool,
    },
    /// Upgrade the installed PCON Windows Service binary in-place inside %ProgramData%\PCON (requires Administrator)
    UpdateService {
        #[arg(long)]
        port: Option<u16>,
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

#[derive(Subcommand)]
enum RelayCommands {
    /// Connect this PC to your personal Cloudflare Workers zero-trust relay
    Setup {
        /// Base HTTPS URL of your deployed Cloudflare Worker (e.g. https://pcon-relay.name.workers.dev)
        #[arg(long)]
        url: String,
        /// The PCON_RELAY_SECRET uploaded to Cloudflare (or set env var PCON_RELAY_SECRET to avoid shell history)
        #[arg(long)]
        secret: Option<String>,
        /// Optional 32-hex-char room ID (auto-generated or preserved from existing config if omitted)
        #[arg(long)]
        room_id: Option<String>,
        /// Skip the live `/health` check against the relay URL
        #[arg(long)]
        skip_check: bool,
    },
    /// Show current cloud relay configuration and probe `/health`
    Status,
    /// Disable outbound cloud relay connection
    Disable,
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

    let (relay_stop_tx, relay_stop_rx) = tokio::sync::watch::channel(false);
    let relay_task = cfg
        .relay
        .clone()
        .filter(|r| r.is_active())
        .map(|relay_cfg| {
            tokio::spawn(relay::run_relay_loop(
                Arc::clone(&state),
                relay_cfg,
                relay_stop_rx,
            ))
        });

    info!(
        pc_name = %cfg.pc_name,
        lan_ip = %net.lan_ip,
        wan_host = ?net.wan_host,
        mac = %net.mac,
        port = cfg.port,
        dry_run,
        relay_enabled = relay_task.is_some(),
        data_dir = %data_dir.display(),
        "starting PCON agent"
    );

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], cfg.port));
    let server_res = run_https_server(state, tls.cert_path, tls.key_path, bind_addr, handle).await;

    let _ = relay_stop_tx.send(true);
    if let Some(task) = relay_task {
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    server_res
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
            && resp.status().is_success()
        {
            println!("Revoked device '{device_id}' in running agent.");
            return Ok(());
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
    match cfg.relay.as_ref() {
        Some(r) if r.is_active() => {
            println!("  Cloud Relay : Enabled ({} | room={}...)", r.url, &r.room_id[..r.room_id.len().min(8)]);
        }
        Some(r) => {
            println!("  Cloud Relay : Disabled ({})", r.url);
        }
        None => {
            println!("  Cloud Relay : Not configured");
        }
    }
    println!("  TLS Cert FP : {}", tls.fingerprint_sha256);
    println!(
        "  Power Caps  : sleep={}, hibernate={}, uefi_restart={}",
        caps.sleep, caps.hibernate, caps.uefi_restart
    );
    Ok(())
}

async fn cli_relay_setup(
    data_dir_override: Option<PathBuf>,
    url: String,
    secret: Option<String>,
    room_id_override: Option<String>,
    skip_check: bool,
) -> Result<()> {
    let clean_url = url.trim().trim_end_matches('/').to_string();
    if !(clean_url.starts_with("https://") || clean_url.starts_with("http://")) {
        bail!("--url must start with https:// (e.g. https://pcon-relay.yourname.workers.dev)");
    }
    let resolved_secret = secret
        .or_else(|| std::env::var("PCON_RELAY_SECRET").ok())
        .unwrap_or_default();
    let clean_secret = resolved_secret.trim();
    if clean_secret.len() < 32 {
        bail!("provide a 32+ char secret via --secret or the PCON_RELAY_SECRET environment variable");
    }

    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let mut cfg = load_or_create_config(&data_dir, None)?;

    let room_id = match room_id_override {
        Some(explicit) => {
            let trimmed = explicit.trim().to_ascii_lowercase();
            if trimmed.len() < 16 || trimmed.len() > 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("--room-id must be 16-64 lowercase hex characters");
            }
            trimmed
        }
        None => cfg
            .relay
            .as_ref()
            .map(|r| r.room_id.clone())
            .filter(|id| id.len() >= 16)
            .unwrap_or_else(|| random_hex_token(16)),
    };

    if !skip_check {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()?;
        let health_url = format!("{clean_url}/health");
        match client.get(&health_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    let configured = val
                        .get("configured")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if configured {
                        println!("Verified relay health: OK ({health_url})");
                    } else {
                        println!("Warning: relay is reachable at {health_url}, but PCON_RELAY_SECRET is not set on Cloudflare yet.");
                        println!("  Run inside cloud-relay\\: npx wrangler secret put PCON_RELAY_SECRET");
                    }
                }
            }
            Ok(resp) => {
                println!(
                    "Warning: {health_url} returned HTTP {} — saving config anyway.",
                    resp.status()
                );
            }
            Err(err) => {
                println!("Warning: could not reach {health_url} ({err}) — saving config anyway.");
            }
        }
    }

    let agent_token = derive_relay_token(clean_secret, "agent", &room_id);
    let client_token = derive_relay_token(clean_secret, "client", &room_id);

    let relay_cfg = RelayAgentConfig {
        enabled: true,
        url: clean_url.clone(),
        room_id: room_id.clone(),
        agent_token,
        client_token,
    };
    let hash = relay_cfg.config_hash();
    cfg.relay = Some(relay_cfg);
    save_config(&data_dir, &cfg)?;

    println!("\nSaved zero-trust Cloud Relay configuration to {}", data_dir.join("config.json").display());
    println!("  Relay URL   : {clean_url}");
    println!("  Room ID     : {room_id}");
    println!("  Config Hash : {hash}");
    println!("\nNext steps:");
    println!("  1. Restart the Windows service (Admin PowerShell): Restart-Service PCONAgent");
    println!("  2. Open PCON once on home Wi-Fi — it will auto-sync your relay config & E2EE key over LAN!");
    Ok(())
}

async fn cli_relay_status(data_dir_override: Option<PathBuf>) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let cfg = load_or_create_config(&data_dir, None)?;
    match cfg.relay {
        None => {
            println!("Cloud Relay is not configured in {}", data_dir.join("config.json").display());
            println!("Run: pcon-agent relay setup --url https://<your-worker>.workers.dev --secret <secret>");
        }
        Some(r) => {
            println!("Cloud Relay Status");
            println!("  Data Dir    : {}", data_dir.display());
            println!("  Enabled     : {}", r.is_active());
            println!("  Relay URL   : {}", r.url);
            println!("  Room ID     : {}", r.room_id);
            println!("  Config Hash : {}", r.config_hash());
            if r.is_active() {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(6))
                    .build()?;
                let health_url = format!("{}/health", r.url.trim_end_matches('/'));
                match client.get(&health_url).send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        println!("  Health Probe: HTTP {status} {body}");
                    }
                    Err(err) => println!("  Health Probe: FAILED ({err})"),
                }
            }
        }
    }
    Ok(())
}

fn cli_relay_disable(data_dir_override: Option<PathBuf>) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir_override.as_deref());
    let mut cfg = load_or_create_config(&data_dir, None)?;
    if let Some(r) = cfg.relay.as_mut() {
        r.enabled = false;
        save_config(&data_dir, &cfg)?;
        println!("Disabled Cloud Relay in {}. Restart PCONAgent to disconnect.", data_dir.join("config.json").display());
    } else {
        println!("Cloud Relay was not configured.");
    }
    Ok(())
}

/// Low-footprint Tokio runtime for the background service (2 worker threads instead of 1 per CPU core).
pub fn build_service_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .thread_name("pcon-worker")
        .enable_all()
        .build()
        .context("failed to build PCON service Tokio runtime")
}

/// Minimal single-threaded Tokio runtime for short-lived CLI commands (`pair`, `devices`, `relay`).
fn build_cli_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build PCON CLI Tokio runtime")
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
        Commands::UpdateService { port, dry_run } => {
            #[cfg(windows)]
            {
                service::win_service::update_service(port, dry_run)
            }
            #[cfg(not(windows))]
            {
                let _ = (port, dry_run);
                bail!("update-service is only supported on Windows")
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
            let rt = build_service_runtime()?;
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
            let rt = build_cli_runtime()?;
            rt.block_on(cli_pair(cli.data_dir, port))
        }
        Commands::Devices { action } => {
            let rt = build_cli_runtime()?;
            match action {
                DeviceCommands::List { port } => rt.block_on(cli_devices_list(cli.data_dir, port)),
                DeviceCommands::Revoke { device_id, port } => {
                    rt.block_on(cli_devices_revoke(cli.data_dir, port, device_id))
                }
            }
        }
        Commands::Relay { action } => {
            let rt = build_cli_runtime()?;
            match action {
                RelayCommands::Setup {
                    url,
                    secret,
                    room_id,
                    skip_check,
                } => rt.block_on(cli_relay_setup(
                    cli.data_dir,
                    url,
                    secret,
                    room_id,
                    skip_check,
                )),
                RelayCommands::Status => rt.block_on(cli_relay_status(cli.data_dir)),
                RelayCommands::Disable => cli_relay_disable(cli.data_dir),
            }
        }
    }
}
