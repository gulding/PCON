use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const RELAY_ENVELOPE_VERSION: u32 = 1;
pub const DEFAULT_AGENT_PORT: u16 = 51820;
pub const DEFAULT_RELAY_PORT: u16 = 51821;
pub const MDNS_SERVICE_TYPE: &str = "_pcon._tcp.local.";

pub const HEADER_DEVICE_ID: &str = "x-pcon-device-id";
pub const HEADER_TIMESTAMP: &str = "x-pcon-timestamp";
pub const HEADER_NONCE: &str = "x-pcon-nonce";
pub const HEADER_SIGNATURE: &str = "x-pcon-signature";
pub const HEADER_LOCAL_ADMIN: &str = "x-pcon-local-admin";
pub const HEADER_RELAY_TOKEN: &str = "x-pcon-relay-token";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Shutdown,
    ForceShutdown,
    Restart,
    RestartUefi,
    Sleep,
    Hibernate,
    Lock,
    CancelShutdown,
}

impl PowerAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PowerAction::Shutdown => "shutdown",
            PowerAction::ForceShutdown => "force_shutdown",
            PowerAction::Restart => "restart",
            PowerAction::RestartUefi => "restart_uefi",
            PowerAction::Sleep => "sleep",
            PowerAction::Hibernate => "hibernate",
            PowerAction::Lock => "lock",
            PowerAction::CancelShutdown => "cancel_shutdown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerCapabilities {
    pub sleep: bool,
    pub hibernate: bool,
    pub uefi_restart: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAction {
    pub action: PowerAction,
    pub execute_at_unix: i64,
    pub remaining_seconds: u64,
    pub requested_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResponse {
    pub ok: bool,
    pub app: String,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemTelemetry {
    pub cpu_percent: f32,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    pub pc_name: String,
    pub uptime_seconds: u64,
    pub version: String,
    pub dry_run: bool,
    pub capabilities: PowerCapabilities,
    pub pending_action: Option<PendingAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<SystemTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_config_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerRequest {
    pub action: PowerAction,
    #[serde(default)]
    pub delay_seconds: u64,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerResponse {
    pub ok: bool,
    pub action: PowerAction,
    pub scheduled: bool,
    pub delay_seconds: u64,
    pub dry_run: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequest {
    pub pairing_token: String,
    pub device_name: String,
    pub public_key_spki_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResponse {
    pub device_id: String,
    pub pc_name: String,
    pub mac: String,
    pub broadcast: String,
    pub wan_host: Option<String>,
    pub capabilities: PowerCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayClientConfig>,
}

/// Zero-trust cloud relay parameters distributed ONLY over pinned LAN TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayClientConfig {
    pub enabled: bool,
    #[serde(default)]
    pub relay_url: String,
    #[serde(default)]
    pub room_id: String,
    #[serde(default)]
    pub client_token: String,
    #[serde(default)]
    pub e2ee_key_b64: String,
    #[serde(default)]
    pub config_hash: String,
}

/// Opaque AES-256-GCM envelope passed through the blind Cloudflare Workers relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayEnvelope {
    pub v: u32,
    pub req_id: String,
    pub device_id: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

/// Decrypted inner RPC request sent from Android to Windows over the E2EE relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInnerRequest {
    pub method: String,
    pub path: String,
    pub timestamp: i64,
    pub nonce: String,
    pub signature: String,
    #[serde(default)]
    pub body: String,
}

/// Decrypted inner RPC response returned from Windows to Android over the E2EE relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInnerResponse {
    pub status: u16,
    #[serde(default)]
    pub body: String,
}

/// Compact QR code payload scanned by the Android app to pair in one step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub v: u32,
    pub name: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wan: Option<String>,
    pub port: u16,
    pub mac: String,
    pub bcast: String,
    pub fp: String,
    pub tok: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub paired_at_unix: i64,
    pub last_seen_unix: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceListResponse {
    pub devices: Vec<PairedDeviceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeRequest {
    pub mac: String,
    #[serde(default)]
    pub broadcast: Option<String>,
    #[serde(default = "default_wol_port")]
    pub port: u16,
}

fn default_wol_port() -> u16 {
    9
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeResponse {
    pub ok: bool,
    pub mac: String,
    pub broadcast: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalStartPairingResponse {
    pub qr_payload: PairingQrPayload,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPairingStatusResponse {
    pub active: bool,
    pub paired_device: Option<PairedDeviceInfo>,
}
