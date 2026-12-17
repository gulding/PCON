package com.pcon.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.pcon.app.model.PcProfile
import com.pcon.app.model.WanWakeMode
import com.pcon.app.ui.theme.BorderSubtleDark
import com.pcon.app.ui.theme.CyanAccent
import com.pcon.app.ui.theme.EmeraldAccent
import com.pcon.app.ui.theme.RedAccent
import com.pcon.app.ui.theme.SurfaceVariantDark
import com.pcon.app.ui.theme.TextSecondaryDark

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PcSettingsSheet(
    profile: PcProfile,
    onDismiss: () -> Unit,
    onSave: (PcProfile) -> Unit,
    onSyncRelay: () -> Unit,
    onDelete: (String) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var name by remember(profile) { mutableStateOf(profile.name) }
    var lanHost by remember(profile) { mutableStateOf(profile.lanHost) }
    var wanHost by remember(profile) { mutableStateOf(profile.wanHost) }
    var portText by remember(profile) { mutableStateOf(profile.port.toString()) }
    var mac by remember(profile) { mutableStateOf(profile.macAddress) }
    var broadcast by remember(profile) { mutableStateOf(profile.broadcastAddress) }
    var wanWakeMode by remember(profile) { mutableStateOf(profile.wanWakeMode) }
    var wanWolHost by remember(profile) { mutableStateOf(profile.wanWolHost) }
    var wanWolPortText by remember(profile) { mutableStateOf(profile.wanWolPort.toString()) }
    var wanRelayFp by remember(profile) { mutableStateOf(profile.wanRelayCertFingerprint) }
    var requireBiometrics by remember(profile) { mutableStateOf(profile.requireBiometrics) }
    var hideNetworkInfo by remember(profile) { mutableStateOf(profile.hideNetworkInfo) }
    var relayUrl by remember(profile) { mutableStateOf(profile.relayUrl) }
    var relayRoomId by remember(profile) { mutableStateOf(profile.relayRoomId) }
    var relayClientToken by remember(profile) { mutableStateOf(profile.relayClientToken) }
    var relayE2eeKeyB64 by remember(profile) { mutableStateOf(profile.relayE2eeKeyB64) }
    var relayConfigHash by remember(profile) { mutableStateOf(profile.relayConfigHash) }
    var showUnpairConfirm by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "PC & Network Settings",
                style = MaterialTheme.typography.titleLarge
            )

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Display Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = lanHost,
                    onValueChange = { lanHost = it },
                    label = { Text("LAN IP") },
                    singleLine = true,
                    modifier = Modifier.weight(2f)
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter(Char::isDigit) },
                    label = { Text("Port") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f)
                )
            }

            OutlinedTextField(
                value = wanHost,
                onValueChange = { wanHost = it },
                label = { Text("Direct WAN / Tailscale IP (optional)") },
                placeholder = { Text("e.g. 100.88.12.5") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            // Zero-Trust E2EE Cloud Relay card (auto-synced over LAN)
            val relayActive = relayUrl.isNotBlank() &&
                relayRoomId.isNotBlank() &&
                relayClientToken.isNotBlank() &&
                relayE2eeKeyB64.isNotBlank()

            Surface(
                color = SurfaceVariantDark,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(
                    1.dp,
                    if (relayActive) CyanAccent.copy(alpha = 0.45f) else BorderSubtleDark
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Zero-Trust Cloud Relay (4G/5G)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = if (relayActive) "E2EE Active" else "Not Synced",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = if (relayActive) EmeraldAccent else TextSecondaryDark
                        )
                    }

                    if (relayActive) {
                        Text(
                            text = if (hideNetworkInfo) {
                                "Relay URL hidden · Room ${relayRoomId.take(8)}… · AES-256-GCM + ECDSA"
                            } else {
                                "$relayUrl\nRoom: ${relayRoomId.take(12)}… · AES-256-GCM + ECDSA"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = TextSecondaryDark
                        )
                    } else {
                        Text(
                            text = "Zero open router ports, zero VPN apps. Run `pcon-agent relay setup` on your PC, then sync while on home Wi-Fi.",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondaryDark
                        )
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = onSyncRelay,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Sync from PC (LAN)")
                        }
                        if (relayActive) {
                            TextButton(
                                onClick = {
                                    relayUrl = ""
                                    relayRoomId = ""
                                    relayClientToken = ""
                                    relayE2eeKeyB64 = ""
                                    relayConfigHash = ""
                                }
                            ) {
                                Text("Clear", color = RedAccent)
                            }
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = mac,
                    onValueChange = { mac = it },
                    label = { Text("MAC Address") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = broadcast,
                    onValueChange = { broadcast = it },
                    label = { Text("LAN Broadcast") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            Text("WAN Wake Strategy (Turning PC ON from 4G/5G)", style = MaterialTheme.typography.titleSmall)

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                WanWakeMode.entries.forEach { mode ->
                    FilterChip(
                        selected = wanWakeMode == mode,
                        onClick = {
                            wanWakeMode = mode
                            if (mode == WanWakeMode.WOL_RELAY && wanWolPortText == "9") {
                                wanWolPortText = "51821"
                            } else if (mode == WanWakeMode.ROUTER_WOW && wanWolPortText == "51821") {
                                wanWolPortText = "9"
                            }
                        },
                        label = { Text(mode.label) }
                    )
                }
            }

            if (wanWakeMode == WanWakeMode.ROUTER_WOW) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = wanWolHost,
                        onValueChange = { wanWolHost = it },
                        label = { Text("Router DDNS / Public IP") },
                        placeholder = { Text("myhome.duckdns.org") },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = wanWolPortText,
                        onValueChange = { wanWolPortText = it.filter(Char::isDigit) },
                        label = { Text("UDP Port") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }
            } else if (wanWakeMode == WanWakeMode.WOL_RELAY) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = wanWolHost,
                        onValueChange = { wanWolHost = it },
                        label = { Text("Relay Tailscale IP") },
                        placeholder = { Text("100.x.y.z") },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = wanWolPortText,
                        onValueChange = { wanWolPortText = it.filter(Char::isDigit) },
                        label = { Text("Port") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = wanRelayFp,
                    onValueChange = { wanRelayFp = it.trim() },
                    label = { Text("Relay TLS Cert SHA-256 Pin (64 hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Biometric Confirmation", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Require fingerprint or PIN before Shutdown, Force Off, or Restart",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(checked = requireBiometrics, onCheckedChange = { requireBiometrics = it })
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Hide IP & MAC on Home Screen", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Clean privacy view for screenshots — tap the subtitle to peek for 5 seconds",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(checked = hideNetworkInfo, onCheckedChange = { hideNetworkInfo = it })
            }

            Text(
                text = "Pinned TLS Cert: ${profile.certFingerprintSha256.take(24)}...",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(6.dp))

            Button(
                onClick = {
                    val updated = profile.copy(
                        name = name.trim().ifBlank { profile.name },
                        lanHost = lanHost.trim(),
                        wanHost = wanHost.trim(),
                        port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: profile.port,
                        macAddress = mac.trim().uppercase(),
                        broadcastAddress = broadcast.trim().ifBlank { "255.255.255.255" },
                        wanWakeMode = wanWakeMode,
                        wanWolHost = wanWolHost.trim(),
                        wanWolPort = wanWolPortText.toIntOrNull()?.coerceIn(1, 65535) ?: 9,
                        wanRelayCertFingerprint = wanRelayFp.trim().lowercase(),
                        requireBiometrics = requireBiometrics,
                        hideNetworkInfo = hideNetworkInfo,
                        relayUrl = relayUrl.trim().trimEnd('/'),
                        relayRoomId = relayRoomId.trim(),
                        relayClientToken = relayClientToken.trim(),
                        relayE2eeKeyB64 = relayE2eeKeyB64.trim(),
                        relayConfigHash = relayConfigHash.trim()
                    )
                    onSave(updated)
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Save Settings")
            }

            OutlinedButton(
                onClick = { showUnpairConfirm = true },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = RedAccent),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Remove / Unpair This PC")
            }
        }
    }

    if (showUnpairConfirm) {
        AlertDialog(
            onDismissRequest = { showUnpairConfirm = false },
            title = { Text("Unpair ${profile.name}?") },
            text = {
                Text("This will revoke this phone's key on the PC (if reachable) and delete the local profile. You will need to scan a new QR code to reconnect.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showUnpairConfirm = false
                        onDelete(profile.id)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = RedAccent)
                ) {
                    Text("Unpair & Remove")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUnpairConfirm = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}
