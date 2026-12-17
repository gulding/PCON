package com.pcon.app.ui

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.pcon.app.data.PcRepository
import com.pcon.app.model.ConnectionRoute
import com.pcon.app.model.PcLiveState
import com.pcon.app.model.PcProfile
import com.pcon.app.model.PowerAction
import com.pcon.app.network.MdnsDiscovery
import com.pcon.app.network.PconApiClient
import com.pcon.app.widget.PconTacticalWidget
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class PconViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = PcRepository(application)
    private val apiClient = PconApiClient.shared
    private val mdns = MdnsDiscovery(application)

    val profiles: StateFlow<List<PcProfile>> = repository.profiles

    private val _selectedPcId = MutableStateFlow<String?>(repository.firstProfile()?.id)
    val selectedPcId: StateFlow<String?> = _selectedPcId.asStateFlow()

    private val _liveStates = MutableStateFlow<Map<String, PcLiveState>>(emptyMap())
    val liveStates: StateFlow<Map<String, PcLiveState>> = _liveStates.asStateFlow()

    private val _isPairing = MutableStateFlow(false)
    val isPairing: StateFlow<Boolean> = _isPairing.asStateFlow()

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val messages: SharedFlow<String> = _messages.asSharedFlow()

    private var pollJob: Job? = null
    private var isForegrounded = false

    init {
        // Keep mDNS discovered LAN IPs reflected into live state
        viewModelScope.launch {
            mdns.discoveredByMac.collect { macToIp ->
                for (profile in profiles.value) {
                    val ip = macToIp[profile.macAddress.uppercase()]
                    if (ip != null) {
                        _liveStates.update { current ->
                            val prev = current[profile.id] ?: PcLiveState()
                            current + (profile.id to prev.copy(discoveredLanIp = ip))
                        }
                    }
                }
            }
        }

        // Auto-select a valid PC whenever the profile list changes
        viewModelScope.launch {
            profiles.collect { list ->
                val currentId = _selectedPcId.value
                if (list.isEmpty()) {
                    _selectedPcId.value = null
                } else if (currentId == null || list.none { it.id == currentId }) {
                    _selectedPcId.value = list.first().id
                }
            }
        }
    }

    fun onAppForegrounded() {
        if (isForegrounded) return
        isForegrounded = true
        mdns.start()
        startStatusPolling()
    }

    fun onAppBackgrounded() {
        isForegrounded = false
        pollJob?.cancel()
        pollJob = null
        mdns.stop()
    }

    private fun startStatusPolling() {
        pollJob?.cancel()
        pollJob = viewModelScope.launch {
            while (isActive) {
                val active = currentProfile()
                if (active != null) {
                    refreshProfile(active, silent = true)
                }
                delay(5000L)
            }
        }
    }

    fun selectPc(id: String) {
        _selectedPcId.value = id
        val target = profiles.value.firstOrNull { it.id == id } ?: return
        viewModelScope.launch { refreshProfile(target, silent = false) }
    }

    fun refreshSelected() {
        val active = currentProfile() ?: return
        viewModelScope.launch { refreshProfile(active, silent = false) }
    }

    private suspend fun refreshProfile(profile: PcProfile, silent: Boolean) {
        if (!silent) {
            _liveStates.update { map ->
                val prev = map[profile.id] ?: PcLiveState()
                map + (profile.id to prev.copy(isChecking = true))
            }
        }

        val discoveredIp = mdns.discoveredByMac.value[profile.macAddress.uppercase()]
        val onLanCapable = shouldTryLan()
        val (route, status) = apiClient.fetchStatus(
            profile = profile,
            discoveredLanIp = discoveredIp,
            onWifi = onLanCapable
        )

        // Update cached LAN IP only when LAN actually succeeded, merging cleanly against latest stored profile
        if (route == ConnectionRoute.LAN && discoveredIp != null && discoveredIp != profile.lanHost && status != null) {
            repository.updateLanHostIfPresent(profile.id, discoveredIp)
        }

        // Auto-sync zero-trust Cloud Relay config over pinned LAN TLS whenever the PC's relay config hash changes
        if (route == ConnectionRoute.LAN && status != null) {
            val remoteHash = status.relayConfigHash.orEmpty()
            if (remoteHash.isNotEmpty() && remoteHash != profile.relayConfigHash) {
                apiClient.syncRelayConfigFromLan(profile, discoveredLanIp = discoveredIp)
                    .onSuccess { relayCfg ->
                        if (relayCfg.enabled && relayCfg.relayUrl.isNotBlank() && relayCfg.e2eeKeyB64.isNotBlank()) {
                            repository.updateRelayConfigIfPresent(
                                profileId = profile.id,
                                relayUrl = relayCfg.relayUrl,
                                roomId = relayCfg.roomId,
                                clientToken = relayCfg.clientToken,
                                e2eeKeyB64 = relayCfg.e2eeKeyB64,
                                configHash = relayCfg.configHash.ifBlank { remoteHash }
                            )
                            _messages.tryEmit("Zero-trust Cloud Relay synced over LAN!")
                        }
                    }
            } else if (remoteHash.isEmpty() && profile.relayConfigHash.isNotEmpty()) {
                repository.updateRelayConfigIfPresent(
                    profileId = profile.id,
                    relayUrl = "",
                    roomId = "",
                    clientToken = "",
                    e2eeKeyB64 = "",
                    configHash = ""
                )
            }
        }

        _liveStates.update { map ->
            val prev = map[profile.id] ?: PcLiveState()
            map + (profile.id to prev.copy(
                route = route,
                status = status,
                discoveredLanIp = discoveredIp ?: prev.discoveredLanIp,
                isChecking = false
            ))
        }

        // Keep any placed Home Screen Widget synced with fresh status/telemetry
        val defaultPc = repository.firstProfile()
        if (defaultPc?.id == profile.id) {
            PconTacticalWidget.renderAll(getApplication(), defaultPc, route, status)
        }
    }

    fun syncRelayConfig(profile: PcProfile) {
        viewModelScope.launch {
            val discoveredIp = mdns.discoveredByMac.value[profile.macAddress.uppercase()]
            val res = apiClient.syncRelayConfigFromLan(profile, discoveredLanIp = discoveredIp)
            res.onSuccess { relayCfg ->
                if (relayCfg.enabled && relayCfg.relayUrl.isNotBlank() && relayCfg.e2eeKeyB64.isNotBlank()) {
                    val updated = repository.updateRelayConfigIfPresent(
                        profileId = profile.id,
                        relayUrl = relayCfg.relayUrl,
                        roomId = relayCfg.roomId,
                        clientToken = relayCfg.clientToken,
                        e2eeKeyB64 = relayCfg.e2eeKeyB64,
                        configHash = relayCfg.configHash
                    )
                    _messages.tryEmit("Synced Zero-Trust Cloud Relay from ${profile.name}!")
                    if (updated != null) {
                        refreshProfile(updated, silent = false)
                    }
                } else {
                    repository.updateRelayConfigIfPresent(profile.id, "", "", "", "", "")
                    _messages.tryEmit("Cloud Relay is not enabled on ${profile.name} (run `pcon-agent relay setup` on PC)")
                }
            }.onFailure { err ->
                _messages.tryEmit("LAN relay sync failed: ${err.message ?: "Connect to home Wi-Fi first"}")
            }
        }
    }

    fun pairFromQrText(rawJson: String, onPaired: () -> Unit) {
        if (_isPairing.value) return
        viewModelScope.launch {
            _isPairing.value = true
            try {
                val qr = apiClient.parseQrPayload(rawJson)
                val profile = apiClient.pairFromQr(qr)
                repository.upsert(profile)
                _selectedPcId.value = profile.id
                _messages.tryEmit("Paired with ${profile.name}!")
                onPaired()
                refreshProfile(profile, silent = false)
            } catch (e: Throwable) {
                _messages.tryEmit("Pairing failed: ${e.message ?: "Invalid QR code"}")
            } finally {
                _isPairing.value = false
            }
        }
    }

    fun wakePc(profile: PcProfile) {
        viewModelScope.launch {
            val onWifi = isOnWifi()
            val res = apiClient.wakePc(profile, onWifi = onWifi)
            res.onSuccess { detail ->
                _messages.tryEmit(detail)
                // Poll a few times while the PC boots up
                repeat(4) {
                    delay(4000L)
                    refreshProfile(profile, silent = true)
                }
            }.onFailure { err ->
                _messages.tryEmit(err.message ?: "Wake failed")
            }
        }
    }

    fun triggerPowerAction(
        profile: PcProfile,
        action: PowerAction,
        delaySeconds: Long = 0L
    ) {
        viewModelScope.launch {
            val discoveredIp = mdns.discoveredByMac.value[profile.macAddress.uppercase()]
            val res = apiClient.sendPowerAction(
                profile = profile,
                action = action,
                delaySeconds = delaySeconds,
                discoveredLanIp = discoveredIp,
                onWifi = shouldTryLan()
            )
            res.onSuccess { (route, resp) ->
                val prefix = if (resp.dryRun) "[DRY-RUN] " else ""
                _messages.tryEmit("$prefix${resp.detail} (${route.label})")
                delay(500L)
                refreshProfile(profile, silent = true)
            }.onFailure { err ->
                _messages.tryEmit("Action failed: ${err.message ?: "PC unreachable"}")
            }
        }
    }

    fun updateProfile(updated: PcProfile) {
        repository.upsert(updated)
        _messages.tryEmit("Saved settings for ${updated.name}")
        viewModelScope.launch { refreshProfile(updated, silent = false) }
    }

    fun deleteProfile(profileId: String) {
        val target = profiles.value.firstOrNull { it.id == profileId }
        if (target == null) {
            repository.delete(profileId)
            _liveStates.update { it - profileId }
            val remaining = repository.firstProfile()
            val remState = remaining?.let { _liveStates.value[it.id] }
            PconTacticalWidget.renderAll(
                getApplication(),
                remaining,
                remState?.route ?: ConnectionRoute.OFFLINE,
                remState?.status
            )
            return
        }
        viewModelScope.launch {
            val discoveredIp = mdns.discoveredByMac.value[target.macAddress.uppercase()]
            val revokedRemotely = apiClient.revokeDevice(
                profile = target,
                discoveredLanIp = discoveredIp,
                onWifi = shouldTryLan()
            )
            repository.delete(profileId)
            _liveStates.update { it - profileId }
            val remaining = repository.firstProfile()
            val remState = remaining?.let { _liveStates.value[it.id] }
            PconTacticalWidget.renderAll(
                getApplication(),
                remaining,
                remState?.route ?: ConnectionRoute.OFFLINE,
                remState?.status
            )
            val msg = if (revokedRemotely) {
                "Unpaired ${target.name} from PC & removed"
            } else {
                "Removed ${target.name} locally (PC unreachable)"
            }
            _messages.tryEmit(msg)
        }
    }

    fun currentProfile(): PcProfile? {
        val id = _selectedPcId.value
        return profiles.value.firstOrNull { it.id == id } ?: profiles.value.firstOrNull()
    }

    fun isOnWifi(): Boolean {
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return true
        val net = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    private fun shouldTryLan(): Boolean {
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return true
        val net = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    override fun onCleared() {
        super.onCleared()
        pollJob?.cancel()
        mdns.close()
    }
}
