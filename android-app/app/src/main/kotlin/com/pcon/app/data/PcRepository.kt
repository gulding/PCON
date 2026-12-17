package com.pcon.app.data

import android.content.Context
import com.pcon.app.crypto.PconCrypto
import com.pcon.app.model.PcProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

class PcRepository(context: Context) {

    private val file = File(context.filesDir, "pcon_profiles.json")
    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        encodeDefaults = true
    }

    private val _profiles = MutableStateFlow(loadFromDisk())
    val profiles: StateFlow<List<PcProfile>> = _profiles.asStateFlow()

    private fun loadFromDisk(): List<PcProfile> {
        if (!file.exists()) return emptyList()
        return runCatching {
            json.decodeFromString<List<PcProfile>>(file.readText())
        }.getOrDefault(emptyList())
    }

    private fun saveToDisk(list: List<PcProfile>) {
        val tmp = File(file.parentFile, "${file.name}.tmp")
        tmp.writeText(json.encodeToString(list))
        if (!tmp.renameTo(file)) {
            file.writeText(tmp.readText())
            tmp.delete()
        }
    }

    @Synchronized
    fun upsert(profile: PcProfile) {
        val current = _profiles.value
        val existingIdx = current.indexOfFirst { it.id == profile.id }
        val updated = if (existingIdx >= 0) {
            current.toMutableList().apply { set(existingIdx, profile) }
        } else {
            current + profile
        }
        saveToDisk(updated)
        _profiles.value = updated
    }

    @Synchronized
    fun updateLanHostIfPresent(profileId: String, newLanHost: String) {
        val current = _profiles.value
        val existingIdx = current.indexOfFirst { it.id == profileId }
        if (existingIdx < 0) return
        val existing = current[existingIdx]
        if (existing.lanHost == newLanHost) return
        val updated = current.toMutableList().apply {
            set(existingIdx, existing.copy(lanHost = newLanHost))
        }
        saveToDisk(updated)
        _profiles.value = updated
    }

    @Synchronized
    fun updateRelayConfigIfPresent(
        profileId: String,
        relayUrl: String,
        roomId: String,
        clientToken: String,
        e2eeKeyB64: String,
        configHash: String
    ): PcProfile? {
        val current = _profiles.value
        val existingIdx = current.indexOfFirst { it.id == profileId }
        if (existingIdx < 0) return null
        val existing = current[existingIdx]
        val merged = existing.copy(
            relayUrl = relayUrl.trim().trimEnd('/'),
            relayRoomId = roomId.trim(),
            relayClientToken = clientToken.trim(),
            relayE2eeKeyB64 = e2eeKeyB64.trim(),
            relayConfigHash = configHash.trim()
        )
        if (merged == existing) return existing
        val updated = current.toMutableList().apply {
            set(existingIdx, merged)
        }
        saveToDisk(updated)
        _profiles.value = updated
        return merged
    }

    @Synchronized
    fun delete(profileId: String) {
        val existing = _profiles.value.firstOrNull { it.id == profileId }
        if (existing != null) {
            PconCrypto.deleteKey(existing.keyAlias)
        }
        val updated = _profiles.value.filterNot { it.id == profileId }
        saveToDisk(updated)
        _profiles.value = updated
    }

    fun firstProfile(): PcProfile? = _profiles.value.firstOrNull()
}
