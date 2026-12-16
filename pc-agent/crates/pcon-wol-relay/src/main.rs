//! Optional lightweight authenticated LAN Wake-on-LAN relay for WAN wake over Tailscale.
//! Deployable on any always-on LAN device (Raspberry Pi, NAS, Linux mini-PC, or OpenWrt).

use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use p256::ecdsa::VerifyingKey;
use pcon_protocol::{
    DEFAULT_RELAY_PORT, ErrorResponse, HEADER_DEVICE_ID, HEADER_NONCE, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, PROTOCOL_VERSION, PingResponse, ReplayGuard, WakeRequest, WakeResponse,
    cert_pem_fingerprint_sha256, format_mac, generate_self_signed_tls, parse_mac,
    parse_public_key_spki_b64, send_magic_packet, verify_request_signature,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "pcon-wol-relay", version, about = "Authenticated LAN Wake-on-LAN relay for PCON")]
struct Cli {
    #[arg(long, default_value_t = DEFAULT_RELAY_PORT)]
    port: u16,
    /// Directory containing relay_config.json, tls_cert.pem, tls_key.pem
    #[arg(long, default_value = "./pcon-relay-data")]
    data_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayDevice {
    device_id: String,
    device_name: String,
    public_key_spki_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayConfig {
    default_broadcast: String,
    allowed_macs: Vec<String>,
    devices: Vec<RelayDevice>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            default_broadcast: "255.255.255.255".to_string(),
            allowed_macs: vec![],
            devices: vec![],
        }
    }
}

struct RelayState {
    default_broadcast: Ipv4Addr,
    allowed_macs: HashSet<String>,
    keys: HashMap<String, (String, VerifyingKey)>,
    replay_guard: ReplayGuard,
}

async fn handle_ping() -> Json<PingResponse> {
    Json(PingResponse {
        ok: true,
        app: "pcon-wol-relay".to_string(),
        version: PROTOCOL_VERSION,
    })
}

async fn handle_wake(
    State(state): State<Arc<RelayState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WakeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let err = |status: StatusCode, code: &str, msg: &str| {
        (
            status,
            Json(ErrorResponse {
                error: msg.to_string(),
                code: code.to_string(),
            }),
        )
    };

    let device_id = headers
        .get(HEADER_DEVICE_ID)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing_header", "Missing device ID"))?;
    let ts: i64 = headers
        .get(HEADER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_timestamp", "Invalid timestamp"))?;
    let nonce = headers
        .get(HEADER_NONCE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing_nonce", "Missing nonce"))?;
    let sig = headers
        .get(HEADER_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing_sig", "Missing signature"))?;

    let Some((dev_name, vk)) = state.keys.get(device_id) else {
        warn!(peer = %addr.ip(), %device_id, "unknown device rejected by wol-relay");
        return Err(err(StatusCode::UNAUTHORIZED, "unknown_device", "Unauthorized device"));
    };

    let path_and_query = uri
        .0
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.0.path());

    verify_request_signature(vk, method.as_str(), path_and_query, ts, nonce, &body, sig)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid_signature", "Bad signature"))?;

    state
        .replay_guard
        .check_and_record(ts, nonce)
        .map_err(|e| err(StatusCode::UNAUTHORIZED, "replay", &e.to_string()))?;

    let req: WakeRequest = serde_json::from_slice(&body)
        .map_err(|e| err(StatusCode::BAD_REQUEST, "bad_json", &e.to_string()))?;

    let mac_bytes = parse_mac(&req.mac)
        .map_err(|e| err(StatusCode::BAD_REQUEST, "invalid_mac", &e.to_string()))?;
    let normalized_mac = format_mac(&mac_bytes);

    if !state.allowed_macs.is_empty() && !state.allowed_macs.contains(&normalized_mac) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "mac_not_allowed",
            "Target MAC is not in relay allowlist",
        ));
    }

    let broadcast = match &req.broadcast {
        Some(b) => b
            .parse::<Ipv4Addr>()
            .map_err(|_| err(StatusCode::BAD_REQUEST, "invalid_broadcast", "Invalid IPv4 broadcast"))?,
        None => state.default_broadcast,
    };

    send_magic_packet(mac_bytes, broadcast, req.port)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, "wol_failed", &e.to_string()))?;

    info!(
        peer = %addr.ip(),
        device = %dev_name,
        mac = %normalized_mac,
        %broadcast,
        port = req.port,
        "relayed authenticated Wake-on-LAN packet"
    );

    Ok(Json(WakeResponse {
        ok: true,
        mac: normalized_mac,
        broadcast: broadcast.to_string(),
        port: req.port,
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt().init();

    let cli = Cli::parse();
    fs::create_dir_all(&cli.data_dir)?;

    let cfg_path = cli.data_dir.join("relay_config.json");
    let cfg: RelayConfig = if cfg_path.exists() {
        serde_json::from_str(&fs::read_to_string(&cfg_path)?)
            .context("failed to parse relay_config.json")?
    } else {
        let def = RelayConfig::default();
        fs::write(&cfg_path, serde_json::to_string_pretty(&def)?)?;
        println!(
            "Created template config at {}. Add your paired device public key and allowed MACs, then restart.",
            cfg_path.display()
        );
        def
    };

    let cert_path = cli.data_dir.join("tls_cert.pem");
    let key_path = cli.data_dir.join("tls_key.pem");
    let fp = if cert_path.exists() && key_path.exists() {
        cert_pem_fingerprint_sha256(&fs::read_to_string(&cert_path)?)?
    } else {
        let generated = generate_self_signed_tls("pcon-wol-relay")?;
        fs::write(&cert_path, &generated.cert_pem)?;
        fs::write(&key_path, &generated.key_pem)?;
        generated.fingerprint_sha256
    };

    let mut keys = HashMap::new();
    for dev in cfg.devices {
        if let Ok(vk) = parse_public_key_spki_b64(&dev.public_key_spki_b64) {
            keys.insert(dev.device_id, (dev.device_name, vk));
        }
    }
    let allowed_macs: HashSet<String> = cfg
        .allowed_macs
        .iter()
        .filter_map(|m| parse_mac(m).ok().map(|b| format_mac(&b)))
        .collect();
    let default_broadcast = cfg
        .default_broadcast
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::BROADCAST);

    let state = Arc::new(RelayState {
        default_broadcast,
        allowed_macs,
        keys,
        replay_guard: ReplayGuard::new(),
    });

    let router = Router::new()
        .route("/api/v1/ping", get(handle_ping))
        .route("/api/v1/wake", post(handle_wake))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state);

    let tls = RustlsConfig::from_pem_file(cert_path, key_path).await?;
    let addr = SocketAddr::from(([0, 0, 0, 0], cli.port));
    info!(%addr, cert_fp = %fp, "pcon-wol-relay listening");

    axum_server::bind_rustls(addr, tls)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}
