use crate::config::AgentConfig;
use crate::netinfo::detect_network_info;
use crate::power::{PowerScheduler, detect_capabilities, system_uptime_seconds};
use crate::security::{AuthRateLimiter, PairedDeviceStore, PairingManager};
use crate::telemetry::TelemetryMonitor;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use pcon_protocol::{
    DeviceListResponse, ErrorResponse, HEADER_DEVICE_ID, HEADER_LOCAL_ADMIN, HEADER_NONCE,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, LocalPairingStatusResponse, LocalStartPairingResponse,
    PROTOCOL_VERSION, PairRequest, PairResponse, PairingQrPayload, PingResponse, PowerRequest,
    PowerResponse, ReplayGuard, StatusResponse, constant_time_eq, verify_request_signature,
};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};

pub struct AppState {
    pub config: AgentConfig,
    pub tls_fingerprint: String,
    pub local_admin_token: String,
    pub devices: PairedDeviceStore,
    pub pairing: PairingManager,
    pub replay_guard: ReplayGuard,
    pub rate_limiter: AuthRateLimiter,
    pub scheduler: PowerScheduler,
    pub telemetry: TelemetryMonitor,
}

impl AppState {
    pub fn build_qr_payload(&self, pairing_token: String) -> PairingQrPayload {
        let net = detect_network_info(&self.config);
        PairingQrPayload {
            v: PROTOCOL_VERSION,
            name: self.config.pc_name.clone(),
            host: net.lan_ip,
            wan: net.wan_host,
            port: self.config.port,
            mac: net.mac,
            bcast: net.broadcast,
            fp: self.tls_fingerprint.clone(),
            tok: pairing_token,
        }
    }
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorResponse {
                error: self.message,
                code: self.code.to_string(),
            }),
        )
            .into_response()
    }
}

struct AuthenticatedDevice {
    device_id: String,
    device_name: String,
}

fn verify_device_request(
    state: &AppState,
    peer_ip: IpAddr,
    method: &Method,
    uri: &OriginalUri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<AuthenticatedDevice, ApiError> {
    if state.rate_limiter.is_banned(peer_ip) {
        warn!(%peer_ip, "blocked request from rate-limited IP");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed authentication attempts; try again later",
        ));
    }

    let get_hdr = |name: &str| -> Result<&str, ApiError> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                state.rate_limiter.record_failure(peer_ip);
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "missing_auth_header",
                    format!("Missing required header: {name}"),
                )
            })
    };

    let device_id = get_hdr(HEADER_DEVICE_ID)?;
    let ts_str = get_hdr(HEADER_TIMESTAMP)?;
    let nonce = get_hdr(HEADER_NONCE)?;
    let sig_b64 = get_hdr(HEADER_SIGNATURE)?;

    let timestamp: i64 = ts_str.parse().map_err(|_| {
        state.rate_limiter.record_failure(peer_ip);
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_timestamp",
            "Invalid X-Pcon-Timestamp header",
        )
    })?;

    let Some((device_name, verifying_key)) = state.devices.get_verifying_key(device_id) else {
        state.rate_limiter.record_failure(peer_ip);
        warn!(%peer_ip, %device_id, "auth failed: unknown or revoked device");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_device",
            "Unknown or revoked device",
        ));
    };

    let path_and_query = uri
        .0
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.0.path());

    // Check signature first so attackers cannot pollute the nonce cache with forged requests
    if let Err(err) = verify_request_signature(
        &verifying_key,
        method.as_str(),
        path_and_query,
        timestamp,
        nonce,
        body,
        sig_b64,
    ) {
        state.rate_limiter.record_failure(peer_ip);
        warn!(%peer_ip, %device_id, %err, "auth failed: invalid signature");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "Request signature verification failed",
        ));
    }

    if let Err(err) = state.replay_guard.check_and_record(timestamp, nonce) {
        state.rate_limiter.record_failure(peer_ip);
        warn!(%peer_ip, %device_id, %err, "auth failed: replay/skew check");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "replay_detected",
            err.to_string(),
        ));
    }

    state.rate_limiter.record_success(peer_ip);
    state.devices.touch_last_seen(device_id);

    Ok(AuthenticatedDevice {
        device_id: device_id.to_string(),
        device_name,
    })
}

fn verify_local_admin(
    state: &AppState,
    peer_ip: IpAddr,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    if !peer_ip.is_loopback() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "loopback_only",
            "Local admin endpoints are restricted to loopback",
        ));
    }
    let candidate = headers
        .get(HEADER_LOCAL_ADMIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(candidate.as_bytes(), state.local_admin_token.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_admin_token",
            "Invalid local admin token",
        ));
    }
    Ok(())
}

async fn handle_ping() -> Json<PingResponse> {
    Json(PingResponse {
        ok: true,
        app: "pcon".to_string(),
        version: PROTOCOL_VERSION,
    })
}

async fn handle_pair(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<PairRequest>,
) -> Result<Json<PairResponse>, ApiError> {
    if state.rate_limiter.is_banned(addr.ip()) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed attempts; try again later",
        ));
    }

    if !state.pairing.verify_and_consume(&req.pairing_token) {
        state.rate_limiter.record_failure(addr.ip());
        warn!(peer = %addr.ip(), "rejected pairing attempt (inactive window or wrong token)");
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "pairing_unavailable",
            "Pairing window is closed or pairing token is invalid/expired",
        ));
    }

    let stored = state
        .devices
        .add_device(req.device_name, req.public_key_spki_b64)
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_public_key",
                format!("Failed to register device public key: {e}"),
            )
        })?;

    state.pairing.mark_completed(stored.to_info());
    state.rate_limiter.record_success(addr.ip());

    let net = detect_network_info(&state.config);
    info!(
        peer = %addr.ip(),
        device_id = %stored.device_id,
        device_name = %stored.device_name,
        "paired new device successfully"
    );

    Ok(Json(PairResponse {
        device_id: stored.device_id,
        pc_name: state.config.pc_name.clone(),
        mac: net.mac,
        broadcast: net.broadcast,
        wan_host: net.wan_host,
        capabilities: detect_capabilities(state.scheduler.dry_run()),
    }))
}

async fn handle_status(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, ApiError> {
    let _dev = verify_device_request(&state, addr.ip(), &method, &uri, &headers, &[])?;
    let pending_action = state.scheduler.pending_action().await;

    Ok(Json(StatusResponse {
        pc_name: state.config.pc_name.clone(),
        uptime_seconds: system_uptime_seconds(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        dry_run: state.scheduler.dry_run(),
        capabilities: detect_capabilities(state.scheduler.dry_run()),
        pending_action,
        telemetry: state.telemetry.snapshot(),
    }))
}

async fn handle_power(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PowerResponse>, ApiError> {
    let dev = verify_device_request(&state, addr.ip(), &method, &uri, &headers, &body)?;
    let req: PowerRequest = serde_json::from_slice(&body).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            format!("Invalid power request payload: {e}"),
        )
    })?;

    info!(
        peer = %addr.ip(),
        device_id = %dev.device_id,
        device_name = %dev.device_name,
        action = req.action.as_str(),
        delay_seconds = req.delay_seconds,
        "authorized power action requested"
    );

    let (scheduled, detail) = state
        .scheduler
        .trigger(
            req.action,
            req.delay_seconds,
            req.message,
            dev.device_name,
        )
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "power_action_failed",
                e.to_string(),
            )
        })?;

    Ok(Json(PowerResponse {
        ok: true,
        action: req.action,
        scheduled,
        delay_seconds: req.delay_seconds,
        dry_run: state.scheduler.dry_run(),
        detail,
    }))
}

async fn handle_devices_list(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
) -> Result<Json<DeviceListResponse>, ApiError> {
    let _dev = verify_device_request(&state, addr.ip(), &method, &uri, &headers, &[])?;
    Ok(Json(DeviceListResponse {
        devices: state.devices.list(),
    }))
}

async fn handle_devices_revoke(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: OriginalUri,
    headers: HeaderMap,
    Path(target_device_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = verify_device_request(&state, addr.ip(), &method, &uri, &headers, &[])?;
    let removed = state
        .devices
        .revoke(&target_device_id)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "revoke_failed", e.to_string()))?;
    if removed {
        info!(by = %caller.device_name, revoked = %target_device_id, "device revoked via API");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "Device ID not found",
        ))
    }
}

async fn handle_local_pair_start(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<LocalStartPairingResponse>, ApiError> {
    verify_local_admin(&state, addr.ip(), &headers)?;
    let (token, expires_in_seconds) = state.pairing.start_session();
    let qr_payload = state.build_qr_payload(token);
    info!("opened 60-second pairing window via local CLI");
    Ok(Json(LocalStartPairingResponse {
        qr_payload,
        expires_in_seconds,
    }))
}

async fn handle_local_pair_status(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<LocalPairingStatusResponse>, ApiError> {
    verify_local_admin(&state, addr.ip(), &headers)?;
    let (active, paired_device) = state.pairing.status();
    Ok(Json(LocalPairingStatusResponse {
        active,
        paired_device,
    }))
}

async fn handle_local_devices_list(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<DeviceListResponse>, ApiError> {
    verify_local_admin(&state, addr.ip(), &headers)?;
    Ok(Json(DeviceListResponse {
        devices: state.devices.list(),
    }))
}

async fn handle_local_devices_revoke(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(target_device_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    verify_local_admin(&state, addr.ip(), &headers)?;
    let removed = state
        .devices
        .revoke(&target_device_id)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "revoke_failed", e.to_string()))?;
    if removed {
        info!(revoked = %target_device_id, "device revoked via local CLI");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "Device ID not found",
        ))
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/ping", get(handle_ping))
        .route("/api/v1/pair", post(handle_pair))
        .route("/api/v1/status", get(handle_status))
        .route("/api/v1/power", post(handle_power))
        .route("/api/v1/devices", get(handle_devices_list))
        .route("/api/v1/devices/{device_id}", delete(handle_devices_revoke))
        .route("/api/v1/local/pair/start", post(handle_local_pair_start))
        .route("/api/v1/local/pair/status", get(handle_local_pair_status))
        .route("/api/v1/local/devices", get(handle_local_devices_list))
        .route(
            "/api/v1/local/devices/{device_id}",
            delete(handle_local_devices_revoke),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

pub async fn run_https_server(
    state: Arc<AppState>,
    cert_path: PathBuf,
    key_path: PathBuf,
    bind_addr: SocketAddr,
    shutdown_handle: axum_server::Handle,
) -> anyhow::Result<()> {
    let tls_config = RustlsConfig::from_pem_file(cert_path, key_path).await?;
    let router = build_router(state);

    info!(%bind_addr, "PCON HTTPS server listening");
    axum_server::bind_rustls(bind_addr, tls_config)
        .handle(shutdown_handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, VerifyingKey};
    use pcon_protocol::{
        PowerAction, encode_public_key_spki_b64, now_unix_secs, sign_request,
    };
    use std::net::Ipv4Addr;

    async fn spawn_test_server() -> (SocketAddr, Arc<AppState>, axum_server::Handle, PathBuf) {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tmp_dir = std::env::temp_dir().join(format!("pcon-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let cfg = AgentConfig {
            pc_name: "TEST-RIG".to_string(),
            port: 0,
            ..Default::default()
        };
        let tls = crate::config::load_or_generate_tls(&tmp_dir, &cfg.pc_name).unwrap();
        let admin_token = crate::config::write_local_admin_token(&tmp_dir).unwrap();
        let devices = PairedDeviceStore::load(&tmp_dir).unwrap();

        let state = Arc::new(AppState {
            config: cfg,
            tls_fingerprint: tls.fingerprint_sha256.clone(),
            local_admin_token: admin_token,
            devices,
            pairing: PairingManager::new(),
            replay_guard: ReplayGuard::new(),
            rate_limiter: AuthRateLimiter::new(),
            scheduler: PowerScheduler::new(true), // dry-run safe!
            telemetry: TelemetryMonitor::start(),
        });

        // Reserve an ephemeral port for testing
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let handle = axum_server::Handle::new();
        let server_state = Arc::clone(&state);
        let server_handle = handle.clone();
        tokio::spawn(async move {
            let _ = run_https_server(
                server_state,
                tls.cert_path,
                tls.key_path,
                addr,
                server_handle,
            )
            .await;
        });

        // Wait until listening
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        for _ in 0..40 {
            if client
                .get(format!("https://{addr}/api/v1/ping"))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        (addr, state, handle, tmp_dir)
    }

    #[tokio::test]
    async fn end_to_end_pair_auth_power_and_replay_rejection() {
        let (addr, state, handle, tmp_dir) = spawn_test_server().await;
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        // 1. Ping works unauthenticated
        let ping: PingResponse = client
            .get(format!("https://{addr}/api/v1/ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ping.ok);
        assert_eq!(ping.app, "pcon");

        // 2. Pairing fails when pairing window is closed
        let sk = SigningKey::random(&mut rand::rngs::OsRng);
        let vk = VerifyingKey::from(&sk);
        let spki = encode_public_key_spki_b64(&vk).unwrap();

        let closed_resp = client
            .post(format!("https://{addr}/api/v1/pair"))
            .json(&PairRequest {
                pairing_token: "wrong".to_string(),
                device_name: "Pixel".to_string(),
                public_key_spki_b64: spki.clone(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(closed_resp.status(), StatusCode::FORBIDDEN);

        // 3. Open pairing via local admin endpoint
        let start_pair: LocalStartPairingResponse = client
            .post(format!("https://{addr}/api/v1/local/pair/start"))
            .header(HEADER_LOCAL_ADMIN, &state.local_admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // 4. Pair with valid one-time token
        let pair_resp: PairResponse = client
            .post(format!("https://{addr}/api/v1/pair"))
            .json(&PairRequest {
                pairing_token: start_pair.qr_payload.tok.clone(),
                device_name: "Test Android".to_string(),
                public_key_spki_b64: spki.clone(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pair_resp.pc_name, "TEST-RIG");

        // 5. Reusing the same pairing token MUST fail
        let reuse_resp = client
            .post(format!("https://{addr}/api/v1/pair"))
            .json(&PairRequest {
                pairing_token: start_pair.qr_payload.tok,
                device_name: "Attacker".to_string(),
                public_key_spki_b64: spki,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(reuse_resp.status(), StatusCode::FORBIDDEN);

        // 6. Signed POST /api/v1/power (scheduled sleep) succeeds in dry-run
        let body = serde_json::to_vec(&PowerRequest {
            action: PowerAction::Sleep,
            delay_seconds: 120,
            message: None,
        })
        .unwrap();
        let ts = now_unix_secs();
        let nonce = uuid::Uuid::new_v4().to_string();
        let sig = sign_request(&sk, "POST", "/api/v1/power", ts, &nonce, &body);

        let power_resp = client
            .post(format!("https://{addr}/api/v1/power"))
            .header(HEADER_DEVICE_ID, &pair_resp.device_id)
            .header(HEADER_TIMESTAMP, ts.to_string())
            .header(HEADER_NONCE, &nonce)
            .header(HEADER_SIGNATURE, &sig)
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(power_resp.status(), StatusCode::OK);
        let parsed_power: PowerResponse = power_resp.json().await.unwrap();
        assert!(parsed_power.scheduled);
        assert!(parsed_power.dry_run);

        // 7. Replaying exact same signed request MUST be rejected
        let replay_resp = client
            .post(format!("https://{addr}/api/v1/power"))
            .header(HEADER_DEVICE_ID, &pair_resp.device_id)
            .header(HEADER_TIMESTAMP, ts.to_string())
            .header(HEADER_NONCE, &nonce)
            .header(HEADER_SIGNATURE, &sig)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // 8. Authenticated GET /api/v1/status reports the pending sleep timer
        let ts2 = now_unix_secs();
        let nonce2 = uuid::Uuid::new_v4().to_string();
        let sig2 = sign_request(&sk, "GET", "/api/v1/status", ts2, &nonce2, &[]);
        let status: StatusResponse = client
            .get(format!("https://{addr}/api/v1/status"))
            .header(HEADER_DEVICE_ID, &pair_resp.device_id)
            .header(HEADER_TIMESTAMP, ts2.to_string())
            .header(HEADER_NONCE, &nonce2)
            .header(HEADER_SIGNATURE, &sig2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(status.pending_action.is_some());
        assert_eq!(status.pending_action.unwrap().action, PowerAction::Sleep);
        #[cfg(windows)]
        {
            let t = status.telemetry.expect("telemetry should be present on Windows");
            assert!(t.ram_total_mb > 0);
            assert!(t.cpu_percent >= 0.0 && t.cpu_percent <= 100.0);
        }

        // 9. Cancel scheduled action
        let cancel_body = serde_json::to_vec(&PowerRequest {
            action: PowerAction::CancelShutdown,
            delay_seconds: 0,
            message: None,
        })
        .unwrap();
        let ts3 = now_unix_secs();
        let nonce3 = uuid::Uuid::new_v4().to_string();
        let sig3 = sign_request(&sk, "POST", "/api/v1/power", ts3, &nonce3, &cancel_body);
        let cancel_resp = client
            .post(format!("https://{addr}/api/v1/power"))
            .header(HEADER_DEVICE_ID, &pair_resp.device_id)
            .header(HEADER_TIMESTAMP, ts3.to_string())
            .header(HEADER_NONCE, &nonce3)
            .header(HEADER_SIGNATURE, &sig3)
            .header("content-type", "application/json")
            .body(cancel_body)
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_resp.status(), StatusCode::OK);

        handle.shutdown();
        let _ = std::fs::remove_dir_all(tmp_dir);
    }
}
