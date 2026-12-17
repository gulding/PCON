package com.pcon.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class PowerAction(
    val wireName: String,
    val label: String,
    val isDestructive: Boolean,
    val supportsTimer: Boolean
) {
    @SerialName("shutdown")
    SHUTDOWN("shutdown", "Shutdown", true, true),

    @SerialName("force_shutdown")
    FORCE_SHUTDOWN("force_shutdown", "Force Off", true, true),

    @SerialName("restart")
    RESTART("restart", "Restart", true, true),

    @SerialName("restart_uefi")
    RESTART_UEFI("restart_uefi", "BIOS / UEFI", true, true),

    @SerialName("sleep")
    SLEEP("sleep", "Sleep", false, true),

    @SerialName("hibernate")
    HIBERNATE("hibernate", "Hibernate", false, true),

    @SerialName("lock")
    LOCK("lock", "Lock", false, true),

    @SerialName("cancel_shutdown")
    CANCEL_SHUTDOWN("cancel_shutdown", "Cancel Timer", false, false);
}

@Serializable
enum class WanWakeMode(val label: String) {
    NONE("LAN Only (Default)"),
    ROUTER_WOW("Router Wake-on-WAN (DDNS + UDP)"),
    WOL_RELAY("Home Relay (pcon-wol-relay over Tailscale)")
}

@Serializable
data class PcProfile(
    val id: String,
    val name: String,
    val lanHost: String,
    val wanHost: String = "",
    val port: Int = 51820,
    val macAddress: String,
    val broadcastAddress: String = "255.255.255.255",
    val certFingerprintSha256: String,
    val deviceId: String,
    val keyAlias: String,
    val wanWakeMode: WanWakeMode = WanWakeMode.NONE,
    val wanWolHost: String = "",
    val wanWolPort: Int = 9,
    val wanRelayCertFingerprint: String = "",
    val requireBiometrics: Boolean = false,
    val hideNetworkInfo: Boolean = false,
    val relayUrl: String = "",
    val relayRoomId: String = "",
    val relayClientToken: String = "",
    val relayE2eeKeyB64: String = "",
    val relayConfigHash: String = ""
) {
    val hasCloudRelay: Boolean
        get() = relayUrl.isNotBlank() &&
            relayRoomId.isNotBlank() &&
            relayClientToken.isNotBlank() &&
            relayE2eeKeyB64.isNotBlank()
}

enum class ConnectionRoute(val label: String) {
    LAN("Online · LAN"),
    WAN("Online · WAN"),
    RELAY("Online · Relay"),
    OFFLINE("Offline")
}

data class PcLiveState(
    val route: ConnectionRoute = ConnectionRoute.OFFLINE,
    val status: StatusResponse? = null,
    val discoveredLanIp: String? = null,
    val isChecking: Boolean = false,
    val lastMessage: String? = null
)

// --- Wire DTOs matching pcon-protocol (Rust) ---

@Serializable
data class PairingQrPayload(
    val v: Int = 1,
    val name: String,
    val host: String,
    val wan: String? = null,
    val port: Int = 51820,
    val mac: String,
    val bcast: String = "255.255.255.255",
    val fp: String,
    val tok: String
)

@Serializable
data class PairRequest(
    @SerialName("pairing_token") val pairingToken: String,
    @SerialName("device_name") val deviceName: String,
    @SerialName("public_key_spki_b64") val publicKeySpkiB64: String
)

@Serializable
data class PowerCapabilities(
    val sleep: Boolean = true,
    val hibernate: Boolean = true,
    @SerialName("uefi_restart") val uefiRestart: Boolean = true,
    @SerialName("dry_run") val dryRun: Boolean = false
)

@Serializable
data class RelayClientConfig(
    val enabled: Boolean = false,
    @SerialName("relay_url") val relayUrl: String = "",
    @SerialName("room_id") val roomId: String = "",
    @SerialName("client_token") val clientToken: String = "",
    @SerialName("e2ee_key_b64") val e2eeKeyB64: String = "",
    @SerialName("config_hash") val configHash: String = ""
)

@Serializable
data class RelayEnvelope(
    val v: Int = 1,
    @SerialName("req_id") val reqId: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("nonce_b64") val nonceB64: String,
    @SerialName("ct_b64") val ctB64: String
)

@Serializable
data class RelayInnerRequest(
    val method: String,
    val path: String,
    val timestamp: Long,
    val nonce: String,
    val signature: String,
    val body: String = ""
)

@Serializable
data class RelayInnerResponse(
    val status: Int,
    val body: String = ""
)

@Serializable
data class PairResponse(
    @SerialName("device_id") val deviceId: String,
    @SerialName("pc_name") val pcName: String,
    val mac: String,
    val broadcast: String,
    @SerialName("wan_host") val wanHost: String? = null,
    val capabilities: PowerCapabilities = PowerCapabilities(),
    val relay: RelayClientConfig? = null
)

@Serializable
data class PingResponse(
    val ok: Boolean,
    val app: String,
    val version: Int
)

@Serializable
data class PendingAction(
    val action: PowerAction,
    @SerialName("execute_at_unix") val executeAtUnix: Long,
    @SerialName("remaining_seconds") val remainingSeconds: Long,
    @SerialName("requested_by") val requestedBy: String
)

@Serializable
data class SystemTelemetry(
    @SerialName("cpu_percent") val cpuPercent: Float = 0f,
    @SerialName("ram_used_mb") val ramUsedMb: Long = 0L,
    @SerialName("ram_total_mb") val ramTotalMb: Long = 0L
)

@Serializable
data class StatusResponse(
    @SerialName("pc_name") val pcName: String,
    @SerialName("uptime_seconds") val uptimeSeconds: Long,
    val version: String,
    @SerialName("dry_run") val dryRun: Boolean = false,
    val capabilities: PowerCapabilities = PowerCapabilities(),
    @SerialName("pending_action") val pendingAction: PendingAction? = null,
    val telemetry: SystemTelemetry? = null,
    @SerialName("relay_config_hash") val relayConfigHash: String? = null
)

@Serializable
data class PowerRequest(
    val action: PowerAction,
    @SerialName("delay_seconds") val delaySeconds: Long = 0,
    val message: String? = null
)

@Serializable
data class PowerResponse(
    val ok: Boolean,
    val action: PowerAction,
    val scheduled: Boolean,
    @SerialName("delay_seconds") val delaySeconds: Long,
    @SerialName("dry_run") val dryRun: Boolean = false,
    val detail: String
)

@Serializable
data class WakeRequest(
    val mac: String,
    val broadcast: String? = null,
    val port: Int = 9
)

@Serializable
data class WakeResponse(
    val ok: Boolean,
    val mac: String,
    val broadcast: String,
    val port: Int
)

@Serializable
data class ErrorResponse(
    val error: String,
    val code: String
)
