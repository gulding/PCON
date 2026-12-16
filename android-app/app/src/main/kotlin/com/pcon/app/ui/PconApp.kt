package com.pcon.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.NightsStay
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import com.pcon.app.crypto.BiometricHelper
import com.pcon.app.model.ConnectionRoute
import com.pcon.app.model.PcLiveState
import com.pcon.app.model.PcProfile
import com.pcon.app.model.PowerAction
import com.pcon.app.ui.theme.AmberAccent
import com.pcon.app.ui.theme.CyanAccent
import com.pcon.app.ui.theme.DeepRedAccent
import com.pcon.app.ui.theme.EmeraldAccent
import com.pcon.app.ui.theme.IndigoAccent
import com.pcon.app.ui.theme.OrangeAccent
import com.pcon.app.ui.theme.PurpleAccent
import com.pcon.app.ui.theme.RedAccent
import com.pcon.app.ui.theme.TextSecondaryDark

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PconApp(
    activity: FragmentActivity,
    vm: PconViewModel = viewModel()
) {
    val profiles by vm.profiles.collectAsState()
    val selectedId by vm.selectedPcId.collectAsState()
    val liveStates by vm.liveStates.collectAsState()
    val isPairing by vm.isPairing.collectAsState()

    val snackbarHostState = remember { SnackbarHostState() }
    var showQrDialog by remember { mutableStateOf(false) }
    var showSettingsSheet by remember { mutableStateOf(false) }
    var showGuideDialog by remember { mutableStateOf(false) }
    var showTimerDialog by remember { mutableStateOf(false) }
    var pendingConfirmAction by remember { mutableStateOf<Pair<PowerAction, Long>?>(null) }

    LaunchedEffect(Unit) {
        vm.messages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val selectedPc = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
    val liveState = selectedPc?.let { liveStates[it.id] } ?: PcLiveState()

    fun dispatchWithOptionalBiometrics(profile: PcProfile, action: PowerAction, delaySeconds: Long) {
        if (profile.requireBiometrics && action.isDestructive && BiometricHelper.canAuthenticate(activity)) {
            BiometricHelper.authenticate(
                activity = activity,
                title = "Confirm ${action.label}",
                subtitle = "Authenticate to execute ${action.label} on ${profile.name}",
                onSuccess = { vm.triggerPowerAction(profile, action, delaySeconds) },
                onError = { /* message handled via prompt UI */ }
            )
        } else {
            vm.triggerPowerAction(profile, action, delaySeconds)
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            tint = EmeraldAccent,
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("PCON", fontWeight = FontWeight.Bold)
                    }
                },
                actions = {
                    if (selectedPc != null) {
                        IconButton(onClick = { vm.refreshSelected() }) {
                            Icon(Icons.Rounded.Refresh, contentDescription = "Refresh status")
                        }
                        IconButton(onClick = { showSettingsSheet = true }) {
                            Icon(Icons.Rounded.Settings, contentDescription = "PC settings")
                        }
                    }
                    IconButton(onClick = { showGuideDialog = true }) {
                        Icon(Icons.AutoMirrored.Rounded.HelpOutline, contentDescription = "Setup guide")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        }
    ) { padding ->
        if (selectedPc == null) {
            EmptyStateScreen(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding),
                onPairClick = { showQrDialog = true },
                onGuideClick = { showGuideDialog = true }
            )
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                // PC Switcher Row
                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    items(profiles, key = { it.id }) { pc ->
                        FilterChip(
                            selected = pc.id == selectedPc.id,
                            onClick = { vm.selectPc(pc.id) },
                            label = { Text(pc.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            leadingIcon = {
                                Icon(Icons.Rounded.Computer, null, modifier = Modifier.size(16.dp))
                            }
                        )
                    }
                    item {
                        AssistChip(
                            onClick = { showQrDialog = true },
                            label = { Text("Pair PC") },
                            leadingIcon = {
                                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(16.dp))
                            }
                        )
                    }
                }

                // Hero Status Card
                PcStatusCard(
                    profile = selectedPc,
                    live = liveState,
                    onCancelTimer = {
                        vm.triggerPowerAction(selectedPc, PowerAction.CANCEL_SHUTDOWN, 0L)
                    }
                )

                // Big Wake PC Hero Button (LAN WoL + Configured WAN Wake)
                Button(
                    onClick = { vm.wakePc(selectedPc) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(58.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = EmeraldAccent,
                        contentColor = Color(0xFF04220F)
                    )
                ) {
                    Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = if (liveState.route == ConnectionRoute.OFFLINE) {
                            "Wake ${selectedPc.name}"
                        } else {
                            "Send Wake-on-LAN Packet"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }

                // Power Control Actions Section
                val isOnline = liveState.route != ConnectionRoute.OFFLINE
                val caps = liveState.status?.capabilities

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Power Controls",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (!isOnline) {
                        Text(
                            text = "PC offline — wake first",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondaryDark
                        )
                    }
                }

                // 2-Column Action Grid
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        PowerActionCard(
                            title = "Sleep",
                            subtitle = "Low-power suspend",
                            icon = Icons.Rounded.Bedtime,
                            accent = CyanAccent,
                            enabled = isOnline && (caps?.sleep != false),
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.SLEEP, 0L) }
                        )
                        PowerActionCard(
                            title = "Lock",
                            subtitle = "Lock Windows screen",
                            icon = Icons.Rounded.Lock,
                            accent = IndigoAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.LOCK, 0L) }
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        PowerActionCard(
                            title = "Hibernate",
                            subtitle = if (caps?.hibernate == false) "Disabled in OS" else "Save state to disk",
                            icon = Icons.Rounded.NightsStay,
                            accent = PurpleAccent,
                            enabled = isOnline && (caps?.hibernate != false),
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.HIBERNATE, 0L) }
                        )
                        PowerActionCard(
                            title = "Restart",
                            subtitle = "Clean reboot",
                            icon = Icons.Rounded.RestartAlt,
                            accent = AmberAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { pendingConfirmAction = PowerAction.RESTART to 0L }
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        PowerActionCard(
                            title = "Shutdown",
                            subtitle = "Power off PC",
                            icon = Icons.Rounded.PowerSettingsNew,
                            accent = RedAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { pendingConfirmAction = PowerAction.SHUTDOWN to 0L }
                        )
                        PowerActionCard(
                            title = "Force Off",
                            subtitle = "Close apps & power off",
                            icon = Icons.Rounded.Dangerous,
                            accent = DeepRedAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { pendingConfirmAction = PowerAction.FORCE_SHUTDOWN to 0L }
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        PowerActionCard(
                            title = "BIOS / UEFI",
                            subtitle = "Reboot to firmware",
                            icon = Icons.Rounded.Memory,
                            accent = OrangeAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { pendingConfirmAction = PowerAction.RESTART_UEFI to 0L }
                        )
                        PowerActionCard(
                            title = "Schedule Timer",
                            subtitle = "Delayed off / sleep",
                            icon = Icons.Rounded.Schedule,
                            accent = EmeraldAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { showTimerDialog = true }
                        )
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))
            }
        }
    }

    if (showQrDialog) {
        QrPairingDialog(
            isPairing = isPairing,
            onDismiss = { showQrDialog = false },
            onQrPayloadDetected = { raw ->
                vm.pairFromQrText(raw) {
                    showQrDialog = false
                }
            }
        )
    }

    if (showSettingsSheet && selectedPc != null) {
        PcSettingsSheet(
            profile = selectedPc,
            onDismiss = { showSettingsSheet = false },
            onSave = { updated ->
                vm.updateProfile(updated)
                showSettingsSheet = false
            },
            onDelete = { id ->
                vm.deleteProfile(id)
                showSettingsSheet = false
            }
        )
    }

    if (showGuideDialog) {
        SetupGuideDialog(onDismiss = { showGuideDialog = false })
    }

    if (showTimerDialog && selectedPc != null) {
        ScheduleTimerDialog(
            pcName = selectedPc.name,
            onDismiss = { showTimerDialog = false },
            onSchedule = { action, delaySec ->
                showTimerDialog = false
                dispatchWithOptionalBiometrics(selectedPc, action, delaySec)
            }
        )
    }

    val confirm = pendingConfirmAction
    if (confirm != null && selectedPc != null) {
        val (action, delaySec) = confirm
        AlertDialog(
            onDismissRequest = { pendingConfirmAction = null },
            title = { Text("Confirm ${action.label}") },
            text = {
                Text("Are you sure you want to send '${action.label}' to ${selectedPc.name}?")
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingConfirmAction = null
                        dispatchWithOptionalBiometrics(selectedPc, action, delaySec)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = RedAccent)
                ) {
                    Text(action.label)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingConfirmAction = null }) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
private fun EmptyStateScreen(
    modifier: Modifier = Modifier,
    onPairClick: () -> Unit,
    onGuideClick: () -> Unit
) {
    Column(
        modifier = modifier.padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            modifier = Modifier
                .size(84.dp)
                .clip(CircleShape)
                .background(EmeraldAccent.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Rounded.PowerSettingsNew,
                contentDescription = null,
                tint = EmeraldAccent,
                modifier = Modifier.size(44.dp)
            )
        }
        Spacer(modifier = Modifier.height(20.dp))
        Text(
            text = "Control Your PC Securely",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = "Wake, sleep, lock, restart, or shut down your Windows PC over LAN or WAN with pinned TLS and hardware-backed cryptographic signing.",
            style = MaterialTheme.typography.bodyMedium,
            color = TextSecondaryDark
        )
        Spacer(modifier = Modifier.height(24.dp))
        Button(
            onClick = onPairClick,
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp),
            shape = RoundedCornerShape(14.dp)
        ) {
            Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
            Spacer(modifier = Modifier.width(8.dp))
            Text("Pair Windows PC via QR Code", fontWeight = FontWeight.SemiBold)
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedButton(
            onClick = onGuideClick,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp)
        ) {
            Text("Windows & Router WAN Setup Guide")
        }
    }
}

@Composable
private fun PcStatusCard(
    profile: PcProfile,
    live: PcLiveState,
    onCancelTimer: () -> Unit
) {
    val badgeColor = when (live.route) {
        ConnectionRoute.LAN -> EmeraldAccent
        ConnectionRoute.WAN -> CyanAccent
        ConnectionRoute.OFFLINE -> Color(0xFF64748B)
    }

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.name,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${live.discoveredLanIp ?: profile.lanHost} · ${profile.macAddress}",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = TextSecondaryDark
                    )
                }
                if (live.isChecking) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = badgeColor
                    )
                } else {
                    Surface(
                        color = badgeColor.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.5f))
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(badgeColor)
                            )
                            Text(
                                text = live.route.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = badgeColor,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = EmeraldAccent,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = "TLS Pinned · ECDSA",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSecondaryDark
                    )
                }

                live.status?.let { st ->
                    Text(
                        text = "Uptime: ${formatDuration(st.uptimeSeconds)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSecondaryDark
                    )
                    if (st.dryRun) {
                        Text(
                            text = "DRY-RUN",
                            style = MaterialTheme.typography.labelSmall,
                            color = AmberAccent,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            val pending = live.status?.pendingAction
            if (pending != null) {
                Surface(
                    color = AmberAccent.copy(alpha = 0.14f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, AmberAccent.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${pending.action.label} scheduled",
                                style = MaterialTheme.typography.labelLarge,
                                color = AmberAccent,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "In ${formatDuration(pending.remainingSeconds)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        TextButton(
                            onClick = onCancelTimer,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Icon(Icons.Rounded.Cancel, null, tint = RedAccent, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Cancel", color = RedAccent, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PowerActionCard(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accent: Color,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val alpha = if (enabled) 1f else 0.42f
    Card(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .clickable(enabled = enabled, onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = alpha)
        ),
        border = BorderStroke(1.dp, if (enabled) accent.copy(alpha = 0.32f) else MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = 0.15f * alpha)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = title,
                    tint = accent.copy(alpha = alpha),
                    modifier = Modifier.size(22.dp)
                )
            }
            Column {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = alpha)
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondaryDark.copy(alpha = alpha),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun ScheduleTimerDialog(
    pcName: String,
    onDismiss: () -> Unit,
    onSchedule: (PowerAction, Long) -> Unit
) {
    var selectedAction by remember { mutableStateOf(PowerAction.SHUTDOWN) }
    var minutesText by remember { mutableStateOf("30") }
    var selectedPresetMinutes by remember { mutableLongStateOf(30L) }

    val timerActions = listOf(
        PowerAction.SHUTDOWN,
        PowerAction.SLEEP,
        PowerAction.HIBERNATE,
        PowerAction.RESTART,
        PowerAction.LOCK
    )
    val presets = listOf(5L, 15L, 30L, 60L, 120L)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Schedule Timer ($pcName)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Action", style = MaterialTheme.typography.labelMedium, color = TextSecondaryDark)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(timerActions) { act ->
                        FilterChip(
                            selected = selectedAction == act,
                            onClick = { selectedAction = act },
                            label = { Text(act.label) }
                        )
                    }
                }

                Text("Delay", style = MaterialTheme.typography.labelMedium, color = TextSecondaryDark)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(presets) { mins ->
                        FilterChip(
                            selected = selectedPresetMinutes == mins,
                            onClick = {
                                selectedPresetMinutes = mins
                                minutesText = mins.toString()
                            },
                            label = { Text(if (mins >= 60) "${mins / 60}h" else "${mins}m") }
                        )
                    }
                }

                OutlinedTextField(
                    value = minutesText,
                    onValueChange = {
                        val digits = it.filter(Char::isDigit)
                        minutesText = digits
                        selectedPresetMinutes = digits.toLongOrNull() ?: -1L
                    },
                    label = { Text("Custom delay (minutes)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            val mins = minutesText.toLongOrNull()?.coerceIn(1L, 1440L)
            Button(
                onClick = { if (mins != null) onSchedule(selectedAction, mins * 60L) },
                enabled = mins != null
            ) {
                Text("Start Timer")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

private fun formatDuration(totalSeconds: Long): String {
    val s = totalSeconds.coerceAtLeast(0L)
    val hours = s / 3600
    val minutes = (s % 3600) / 60
    val seconds = s % 60
    return when {
        hours > 0 -> "${hours}h ${minutes}m"
        minutes > 0 -> "${minutes}m ${seconds}s"
        else -> "${seconds}s"
    }
}
