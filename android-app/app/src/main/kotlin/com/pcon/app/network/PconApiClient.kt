package com.pcon.app.network

import android.os.Build
import com.pcon.app.crypto.PconCrypto
import com.pcon.app.model.ConnectionRoute
import com.pcon.app.model.ErrorResponse
import com.pcon.app.model.PairRequest
import com.pcon.app.model.PairResponse
import com.pcon.app.model.PairingQrPayload
import com.pcon.app.model.PcProfile
import com.pcon.app.model.PowerAction
import com.pcon.app.model.PowerRequest
import com.pcon.app.model.PowerResponse
import com.pcon.app.model.RelayClientConfig
import com.pcon.app.model.RelayEnvelope
import com.pcon.app.model.RelayInnerRequest
import com.pcon.app.model.RelayInnerResponse
import com.pcon.app.model.StatusResponse
import com.pcon.app.model.WakeRequest
import com.pcon.app.model.WakeResponse
import com.pcon.app.model.WanWakeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class PconApiClient {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()
    private val pinnedClientCache = ConcurrentHashMap<String, OkHttpClient>()

    /**
     * Standard system-CA HTTPS client for the public Cloudflare Workers relay endpoint.
     * Payload confidentiality & authenticity remain end-to-end encrypted (AES-256-GCM + ECDSA P-256).
     */
    private val relayHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4000L, TimeUnit.MILLISECONDS)
            .readTimeout(10000L, TimeUnit.MILLISECONDS)
            .writeTimeout(6000L, TimeUnit.MILLISECONDS)
            .build()
    }

    /**
     * Reuses one base pinned OkHttpClient (shared ConnectionPool, Dispatcher, and SSLContext) per TLS fingerprint.
     */
    private fun clientFor(
        certPin: String,
        connectTimeoutMs: Long,
        readTimeoutMs: Long = 5000L
    ): OkHttpClient {
        val key = certPin.trim().lowercase(Locale.US)
        val base = pinnedClientCache.computeIfAbsent(key) { fp ->
            PconCrypto.createPinnedOkHttpClient(fp)
        }
        return base.newBuilder()
            .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
            .build()
    }

    fun parseQrPayload(rawText: String): PairingQrPayload {
        return json.decodeFromString(PairingQrPayload.serializer(), rawText.trim())
    }

    suspend fun pairFromQr(
        qr: PairingQrPayload,
        deviceName: String = defaultPhoneName()
    ): PcProfile = withContext(Dispatchers.IO) {
        val profileId = UUID.randomUUID().toString()
        val keyAlias = "pcon_key_$profileId"
        val spkiB64 = PconCrypto.publicKeySpkiBase64(keyAlias)

        val reqBody = json.encodeToString(
            PairRequest(
                pairingToken = qr.tok,
                deviceName = deviceName,
                publicKeySpkiB64 = spkiB64
            )
        )

        val candidates = buildList {
            if (qr.host.isNotBlank()) add(qr.host.trim())
            if (!qr.wan.isNullOrBlank() && qr.wan.trim() != qr.host.trim()) add(qr.wan.trim())
        }

        var lastError: Throwable? = null
        val client = clientFor(qr.fp, connectTimeoutMs = 3500L, readTimeoutMs = 6000L)

        for (host in candidates) {
            try {
                val url = "https://$host:${qr.port}/api/v1/pair"
                val request = Request.Builder()
                    .url(url)
                    .post(reqBody.toRequestBody(jsonMediaType))
                    .build()

                client.newCall(request).execute().use { resp ->
                    val raw = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        val apiErr = runCatching { json.decodeFromString<ErrorResponse>(raw) }.getOrNull()
                        throw IOException(apiErr?.error ?: "Pairing failed (HTTP ${resp.code})")
                    }
                    val parsed = json.decodeFromString<PairResponse>(raw)
                    val relay = parsed.relay?.takeIf { it.enabled }
                    return@withContext PcProfile(
                        id = profileId,
                        name = parsed.pcName.ifBlank { qr.name },
                        lanHost = qr.host.trim(),
                        wanHost = (parsed.wanHost ?: qr.wan).orEmpty().trim(),
                        port = qr.port,
                        macAddress = parsed.mac.ifBlank { qr.mac },
                        broadcastAddress = parsed.broadcast.ifBlank { qr.bcast },
                        certFingerprintSha256 = qr.fp.lowercase(),
                        deviceId = parsed.deviceId,
                        keyAlias = keyAlias,
                        relayUrl = relay?.relayUrl?.trim()?.trimEnd('/').orEmpty(),
                        relayRoomId = relay?.roomId?.trim().orEmpty(),
                        relayClientToken = relay?.clientToken?.trim().orEmpty(),
                        relayE2eeKeyB64 = relay?.e2eeKeyB64?.trim().orEmpty(),
                        relayConfigHash = relay?.configHash?.trim().orEmpty()
                    )
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }

        PconCrypto.deleteKey(keyAlias)
        throw lastError ?: IOException("Could not reach PC for pairing")
    }

    /**
     * Fetches the PC's zero-trust cloud relay config + per-device AES-256-GCM key over direct pinned LAN TLS.
     * Never called through the cloud relay itself.
     */
    suspend fun syncRelayConfigFromLan(
        profile: PcProfile,
        discoveredLanIp: String? = null
    ): Result<RelayClientConfig> = withContext(Dispatchers.IO) {
        val lanHosts = listOfNotNull(
            discoveredLanIp?.takeIf { it.isNotBlank() },
            profile.lanHost.takeIf { it.isNotBlank() }
        ).distinct()
        var lastError: Throwable? = null
        for (host in lanHosts) {
            try {
                val cfg = signedGet(
                    host = host,
                    port = profile.port,
                    path = "/api/v1/relay-config",
                    profile = profile,
                    connectTimeoutMs = 2000L
                ) { raw ->
                    json.decodeFromString<RelayClientConfig>(raw)
                }
                return@withContext Result.success(cfg)
            } catch (t: Throwable) {
                lastError = t
            }
        }
        Result.failure(lastError ?: IOException("PC is not reachable on local LAN for relay sync"))
    }

    suspend fun fetchStatus(
        profile: PcProfile,
        discoveredLanIp: String? = null,
        onWifi: Boolean = true
    ): Pair<ConnectionRoute, StatusResponse?> = withContext(Dispatchers.IO) {
        val routes = buildCandidateRoutes(profile, discoveredLanIp, onWifi)
        for ((route, host, timeoutMs) in routes) {
            try {
                val status = signedGet(
                    host = host,
                    port = profile.port,
                    path = "/api/v1/status",
                    profile = profile,
                    connectTimeoutMs = timeoutMs
                ) { raw ->
                    json.decodeFromString<StatusResponse>(raw)
                }
                return@withContext route to status
            } catch (_: Throwable) {
                // Try next route (LAN -> Direct WAN -> Cloud Relay)
            }
        }

        if (profile.hasCloudRelay) {
            try {
                val (code, body) = relayRequest(
                    profile = profile,
                    method = "GET",
                    path = "/api/v1/status",
                    bodyBytes = ByteArray(0)
                )
                if (code in 200..299) {
                    val status = json.decodeFromString<StatusResponse>(body)
                    return@withContext ConnectionRoute.RELAY to status
                }
            } catch (_: Throwable) {
                // Relay unreachable or PC agent offline
            }
        }

        ConnectionRoute.OFFLINE to null
    }

    suspend fun sendPowerAction(
        profile: PcProfile,
        action: PowerAction,
        delaySeconds: Long = 0L,
        message: String? = null,
        discoveredLanIp: String? = null,
        onWifi: Boolean = true
    ): Result<Pair<ConnectionRoute, PowerResponse>> = withContext(Dispatchers.IO) {
        val routes = buildCandidateRoutes(profile, discoveredLanIp, onWifi)
        val payloadBytes = json.encodeToString(
            PowerRequest(action = action, delaySeconds = delaySeconds, message = message)
        ).toByteArray(Charsets.UTF_8)

        var lastError: Throwable? = null
        for ((route, host, timeoutMs) in routes) {
            try {
                val resp = signedPost(
                    host = host,
                    port = profile.port,
                    path = "/api/v1/power",
                    bodyBytes = payloadBytes,
                    deviceId = profile.deviceId,
                    keyAlias = profile.keyAlias,
                    certPin = profile.certFingerprintSha256,
                    connectTimeoutMs = timeoutMs
                ) { raw ->
                    json.decodeFromString<PowerResponse>(raw)
                }
                return@withContext Result.success(route to resp)
            } catch (t: Throwable) {
                lastError = t
            }
        }

        if (profile.hasCloudRelay) {
            try {
                val (code, body) = relayRequest(
                    profile = profile,
                    method = "POST",
                    path = "/api/v1/power",
                    bodyBytes = payloadBytes
                )
                if (code in 200..299) {
                    val resp = json.decodeFromString<PowerResponse>(body)
                    return@withContext Result.success(ConnectionRoute.RELAY to resp)
                } else {
                    val apiErr = runCatching { json.decodeFromString<ErrorResponse>(body) }.getOrNull()
                    lastError = IOException(apiErr?.error ?: "Relay command rejected (HTTP $code)")
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }

        Result.failure(lastError ?: IOException("PC is unreachable over LAN, WAN, and Cloud Relay"))
    }

    /**
     * Best-effort remote revocation so unpaired phones do not remain orphaned in `paired_devices.json` on the PC.
     */
    suspend fun revokeDevice(
        profile: PcProfile,
        discoveredLanIp: String? = null,
        onWifi: Boolean = true
    ): Boolean = withContext(Dispatchers.IO) {
        val path = "/api/v1/devices/${profile.deviceId}"
        val routes = buildCandidateRoutes(profile, discoveredLanIp, onWifi)
        for ((_, host, timeoutMs) in routes) {
            try {
                val ts = System.currentTimeMillis() / 1000L
                val nonce = UUID.randomUUID().toString()
                val sig = PconCrypto.signRequest(profile.keyAlias, "DELETE", path, ts, nonce, ByteArray(0))
                val client = clientFor(profile.certFingerprintSha256, connectTimeoutMs = timeoutMs, readTimeoutMs = 3000L)
                val request = Request.Builder()
                    .url("https://$host:${profile.port}$path")
                    .delete()
                    .header("X-Pcon-Device-Id", profile.deviceId)
                    .header("X-Pcon-Timestamp", ts.toString())
                    .header("X-Pcon-Nonce", nonce)
                    .header("X-Pcon-Signature", sig)
                    .build()

                client.newCall(request).execute().use { resp ->
                    if (resp.isSuccessful || resp.code == 404) {
                        return@withContext true
                    }
                }
            } catch (_: Throwable) {
                // Try next route
            }
        }

        if (profile.hasCloudRelay) {
            runCatching {
                val (code, _) = relayRequest(profile, "DELETE", path, ByteArray(0))
                if (code in 200..299 || code == 404) return@withContext true
            }
        }

        false
    }

    suspend fun wakePc(
        profile: PcProfile,
        onWifi: Boolean
    ): Result<String> = withContext(Dispatchers.IO) {
        val notes = mutableListOf<String>()
        var succeeded = false

        // 1. Direct LAN Wake-on-LAN Magic Packet (always attempted on Wi-Fi)
        if (onWifi) {
            val bcastTargets = listOf(profile.broadcastAddress.trim(), "255.255.255.255")
                .filter { it.isNotBlank() }
                .distinct()

            for (target in bcastTargets) {
                runCatching {
                    WolSender.sendUdpMagicPacket(
                        macAddress = profile.macAddress,
                        targetHost = target,
                        port = 9,
                        broadcast = true
                    )
                }.onSuccess {
                    succeeded = true
                    notes.add("LAN WoL -> $target")
                }
            }
        }

        // 2. WAN Wake strategy (when away from home or configured alongside LAN)
        when (profile.wanWakeMode) {
            WanWakeMode.ROUTER_WOW -> {
                if (profile.wanWolHost.isNotBlank()) {
                    runCatching {
                        WolSender.sendUdpMagicPacket(
                            macAddress = profile.macAddress,
                            targetHost = profile.wanWolHost,
                            port = profile.wanWolPort,
                            broadcast = false
                        )
                    }.onSuccess {
                        succeeded = true
                        notes.add("WAN WoW -> ${profile.wanWolHost}:${profile.wanWolPort}")
                    }.onFailure { err ->
                        notes.add("WAN WoW failed: ${err.message}")
                    }
                }
            }

            WanWakeMode.WOL_RELAY -> {
                if (profile.wanWolHost.isNotBlank() && profile.wanRelayCertFingerprint.length == 64) {
                    val bodyBytes = json.encodeToString(
                        WakeRequest(
                            mac = profile.macAddress,
                            broadcast = profile.broadcastAddress.ifBlank { null },
                            port = 9
                        )
                    ).toByteArray(Charsets.UTF_8)

                    runCatching {
                        signedPost(
                            host = profile.wanWolHost.trim(),
                            port = profile.wanWolPort,
                            path = "/api/v1/wake",
                            bodyBytes = bodyBytes,
                            deviceId = profile.deviceId,
                            keyAlias = profile.keyAlias,
                            certPin = profile.wanRelayCertFingerprint.trim(),
                            connectTimeoutMs = 4000L
                        ) { raw ->
                            json.decodeFromString<WakeResponse>(raw)
                        }
                    }.onSuccess {
                        succeeded = true
                        notes.add("Authenticated WAN Relay -> ${profile.wanWolHost}")
                    }.onFailure { err ->
                        notes.add("WAN Relay failed: ${err.message}")
                    }
                }
            }

            WanWakeMode.NONE -> {
                if (!onWifi) {
                    // Fallback: still attempt local UDP in case device is on a VPN bridge
                    runCatching {
                        WolSender.sendUdpMagicPacket(
                            macAddress = profile.macAddress,
                            targetHost = profile.broadcastAddress.ifBlank { "255.255.255.255" },
                            port = 9,
                            broadcast = true
                        )
                    }.onSuccess {
                        succeeded = true
                        notes.add("UDP WoL sent")
                    }
                }
            }
        }

        if (succeeded) {
            Result.success("Wake packet sent (${notes.joinToString(", ")})")
        } else {
            val hint = if (!onWifi && profile.wanWakeMode == WanWakeMode.NONE) {
                "Not on Wi-Fi and no WAN Wake method configured in PC settings."
            } else {
                notes.joinToString("; ").ifBlank { "Failed to send Wake-on-LAN packet" }
            }
            Result.failure(IOException(hint))
        }
    }

    private fun isPrivateLanHost(host: String): Boolean {
        val h = host.trim().lowercase(Locale.US)
        if (h.endsWith(".local")) return true
        val parts = h.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return a == 10 ||
            (a == 192 && b == 168) ||
            (a == 172 && b in 16..31) ||
            (a == 169 && b == 254)
    }

    private fun buildCandidateRoutes(
        profile: PcProfile,
        discoveredLanIp: String?,
        onWifi: Boolean
    ): List<Triple<ConnectionRoute, String, Long>> = buildList {
        val hasWanFallback = profile.wanHost.isNotBlank() || profile.hasCloudRelay
        val lanCandidates = listOfNotNull(
            discoveredLanIp?.takeIf { it.isNotBlank() },
            profile.lanHost.takeIf { it.isNotBlank() }
        ).distinct()

        for (lan in lanCandidates) {
            // On cellular 4G/5G, skip unreachable RFC1918 LAN IPs when WAN/Relay is configured
            // so commands & status checks succeed immediately without a 1.2s LAN timeout stall.
            if (onWifi || !hasWanFallback || !isPrivateLanHost(lan)) {
                add(Triple(ConnectionRoute.LAN, lan, 1200L))
            }
        }
        if (profile.wanHost.isNotBlank() && profile.wanHost !in lanCandidates) {
            add(Triple(ConnectionRoute.WAN, profile.wanHost.trim(), 3500L))
        }
    }

    private fun relayRequest(
        profile: PcProfile,
        method: String,
        path: String,
        bodyBytes: ByteArray
    ): Pair<Int, String> {
        val baseUrl = profile.relayUrl.trim().trimEnd('/')
        val roomId = profile.relayRoomId.trim()
        val clientToken = profile.relayClientToken.trim()
        val e2eeKey = profile.relayE2eeKeyB64.trim()

        val ts = System.currentTimeMillis() / 1000L
        val nonce = UUID.randomUUID().toString()
        val reqId = UUID.randomUUID().toString()
        val sig = PconCrypto.signRequest(profile.keyAlias, method, path, ts, nonce, bodyBytes)

        val inner = RelayInnerRequest(
            method = method.uppercase(Locale.US),
            path = path,
            timestamp = ts,
            nonce = nonce,
            signature = sig,
            body = String(bodyBytes, Charsets.UTF_8)
        )
        val innerBytes = json.encodeToString(inner).toByteArray(Charsets.UTF_8)
        val reqEnvelope = PconCrypto.encryptRelayEnvelope(
            e2eeKeyB64 = e2eeKey,
            direction = "req",
            roomId = roomId,
            reqId = reqId,
            deviceId = profile.deviceId,
            plaintext = innerBytes
        )
        val envelopeJson = json.encodeToString(reqEnvelope)

        val request = Request.Builder()
            .url("$baseUrl/v1/room/$roomId/rpc")
            .post(envelopeJson.toRequestBody(jsonMediaType))
            .header("X-Pcon-Relay-Token", clientToken)
            .build()

        relayHttpClient.newCall(request).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                val apiErr = runCatching { json.decodeFromString<ErrorResponse>(raw) }.getOrNull()
                throw IOException(apiErr?.error ?: "Cloud relay failed (HTTP ${resp.code})")
            }

            val respEnvelope = json.decodeFromString<RelayEnvelope>(raw)
            if (respEnvelope.reqId != reqId || respEnvelope.deviceId != profile.deviceId) {
                throw IOException("Cloud relay envelope mismatch")
            }
            val respPlain = PconCrypto.decryptRelayEnvelope(
                e2eeKeyB64 = e2eeKey,
                direction = "res",
                roomId = roomId,
                envelope = respEnvelope
            )
            val innerResp = json.decodeFromString<RelayInnerResponse>(String(respPlain, Charsets.UTF_8))
            return innerResp.status to innerResp.body
        }
    }

    private fun <T> signedGet(
        host: String,
        port: Int,
        path: String,
        profile: PcProfile,
        connectTimeoutMs: Long,
        parse: (String) -> T
    ): T {
        val ts = System.currentTimeMillis() / 1000L
        val nonce = UUID.randomUUID().toString()
        val sig = PconCrypto.signRequest(profile.keyAlias, "GET", path, ts, nonce, ByteArray(0))

        val client = clientFor(profile.certFingerprintSha256, connectTimeoutMs)
        val request = Request.Builder()
            .url("https://$host:$port$path")
            .get()
            .header("X-Pcon-Device-Id", profile.deviceId)
            .header("X-Pcon-Timestamp", ts.toString())
            .header("X-Pcon-Nonce", nonce)
            .header("X-Pcon-Signature", sig)
            .build()

        client.newCall(request).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                val apiErr = runCatching { json.decodeFromString<ErrorResponse>(raw) }.getOrNull()
                throw IOException(apiErr?.error ?: "Request failed (HTTP ${resp.code})")
            }
            return parse(raw)
        }
    }

    private fun <T> signedPost(
        host: String,
        port: Int,
        path: String,
        bodyBytes: ByteArray,
        deviceId: String,
        keyAlias: String,
        certPin: String,
        connectTimeoutMs: Long,
        parse: (String) -> T
    ): T {
        val ts = System.currentTimeMillis() / 1000L
        val nonce = UUID.randomUUID().toString()
        val sig = PconCrypto.signRequest(keyAlias, "POST", path, ts, nonce, bodyBytes)

        val client = clientFor(certPin, connectTimeoutMs)
        val request = Request.Builder()
            .url("https://$host:$port$path")
            .post(bodyBytes.toRequestBody(jsonMediaType))
            .header("X-Pcon-Device-Id", deviceId)
            .header("X-Pcon-Timestamp", ts.toString())
            .header("X-Pcon-Nonce", nonce)
            .header("X-Pcon-Signature", sig)
            .build()

        client.newCall(request).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                val apiErr = runCatching { json.decodeFromString<ErrorResponse>(raw) }.getOrNull()
                throw IOException(apiErr?.error ?: "Command failed (HTTP ${resp.code})")
            }
            return parse(raw)
        }
    }

    companion object {
        val shared: PconApiClient by lazy { PconApiClient() }

        fun defaultPhoneName(): String {
            val brand = Build.MANUFACTURER?.trim().orEmpty()
            val model = Build.MODEL?.trim().orEmpty()
            return when {
                model.startsWith(brand, ignoreCase = true) && model.isNotBlank() -> model
                brand.isNotBlank() && model.isNotBlank() -> "$brand $model"
                model.isNotBlank() -> model
                else -> "Android Phone"
            }
        }
    }
}
