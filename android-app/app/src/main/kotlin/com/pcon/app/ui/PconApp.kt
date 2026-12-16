package com.pcon.app.ui

import android.os.SystemClock
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.KeyboardArrowDown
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
import androidx.compose.material.icons.rounded.WifiTethering
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.delay
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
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
import com.pcon.app.model.SystemTelemetry
import com.pcon.app.ui.theme.AmberAccent
import com.pcon.app.ui.theme.BorderSubtleDark
import com.pcon.app.ui.theme.CyanAccent
import com.pcon.app.ui.theme.EmeraldAccent
import com.pcon.app.ui.theme.IndigoAccent
import com.pcon.app.ui.theme.OrangeAccent
import com.pcon.app.ui.theme.PurpleAccent
import com.pcon.app.ui.theme.RedAccent
import com.pcon.app.ui.theme.SurfaceDark
import com.pcon.app.ui.theme.SurfaceVariantDark
import com.pcon.app.ui.theme.TextSecondaryDark
import java.util.Locale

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
    var showPcDropdown by remember { mutableStateOf(false) }
    var showQrDialog by remember { mutableStateOf(false) }
    var showSettingsSheet by remember { mutableStateOf(false) }
    var showGuideDialog by remember { mutableStateOf(false) }
    var showTimerDialog by remember { mutableStateOf(false) }
    var isForceMode by remember { mutableStateOf(false) }
    var pendingConfirmAction by remember { mutableStateOf<Pair<PowerAction, Long>?>(null) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> vm.onAppForegrounded()
                Lifecycle.Event.ON_STOP -> vm.onAppBackgrounded()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            vm.onAppBackgrounded()
        }
    }

    LaunchedEffect(Unit) {
        vm.messages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val selectedPc = profiles.firstOrNull { it.id == selectedId } ?: profiles.firstOrNull()
    val liveState = selectedPc?.let { liveStates[it.id] } ?: PcLiveState()
    val statusDotColor = routeAccentColor(liveState.route)

    fun dispatchWithOptionalBiometrics(profile: PcProfile, action: PowerAction, delaySeconds: Long) {
        if (profile.requireBiometrics && action.isDestructive && BiometricHelper.canAuthenticate(activity)) {
            BiometricHelper.authenticate(
                activity = activity,
                title = "Confirm ${action.label}",
                subtitle = "Authenticate to execute ${action.label} on ${profile.name}",
                onSuccess = { vm.triggerPowerAction(profile, action, delaySeconds) },
                onError = { /* handled by system BiometricPrompt UI */ }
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
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        // Brand mark
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(EmeraldAccent.copy(alpha = 0.14f))
                                .border(1.dp, EmeraldAccent.copy(alpha = 0.45f), CircleShape),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = null,
                                tint = EmeraldAccent,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                        Text(
                            text = "PCON",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )

                        // Compact PC Switcher Dropdown Pill
                        if (selectedPc != null) {
                            Box {
                                Surface(
                                    onClick = { showPcDropdown = true },
                                    color = SurfaceDark,
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, BorderSubtleDark)
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(7.dp)
                                                .clip(CircleShape)
                                                .background(statusDotColor)
                                        )
                                        Text(
                                            text = selectedPc.name,
                                            style = MaterialTheme.typography.labelMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.widthIn(max = 115.dp)
                                        )
                                        Icon(
                                            imageVector = Icons.Rounded.KeyboardArrowDown,
                                            contentDescription = "Switch PC",
                                            tint = TextSecondaryDark,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }

                                DropdownMenu(
                                    expanded = showPcDropdown,
                                    onDismissRequest = { showPcDropdown = false },
                                    containerColor = SurfaceDark
                                ) {
                                    profiles.forEach { pc ->
                                        val pcRoute = liveStates[pc.id]?.route ?: ConnectionRoute.OFFLINE
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    text = pc.name,
                                                    fontWeight = if (pc.id == selectedPc.id) FontWeight.Bold else FontWeight.Normal
                                                )
                                            },
                                            leadingIcon = {
                                                Box(
                                                    modifier = Modifier
                                                        .size(8.dp)
                                                        .clip(CircleShape)
                                                        .background(routeAccentColor(pcRoute))
                                                )
                                            },
                                            trailingIcon = {
                                                if (pc.id == selectedPc.id) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.Check,
                                                        contentDescription = null,
                                                        tint = EmeraldAccent,
                                                        modifier = Modifier.size(16.dp)
                                                    )
                                                }
                                            },
                                            onClick = {
                                                showPcDropdown = false
                                                vm.selectPc(pc.id)
                                            }
                                        )
                                    }
                                    HorizontalDivider(color = BorderSubtleDark)
                                    DropdownMenuItem(
                                        text = { Text("Pair New PC", color = EmeraldAccent, fontWeight = FontWeight.SemiBold) },
                                        leadingIcon = {
                                            Icon(
                                                imageVector = Icons.Rounded.Add,
                                                contentDescription = null,
                                                tint = EmeraldAccent,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        },
                                        onClick = {
                                            showPcDropdown = false
                                            showQrDialog = true
                                        }
                                    )
                                }
                            }
                        }
                    }
                },
                actions = {
                    if (selectedPc != null) {
                        IconButton(onClick = { vm.refreshSelected() }) {
                            Icon(Icons.Rounded.Refresh, contentDescription = "Refresh status", tint = TextSecondaryDark)
                        }
                        IconButton(onClick = { showSettingsSheet = true }) {
                            Icon(Icons.Rounded.Settings, contentDescription = "PC settings", tint = TextSecondaryDark)
                        }
                    }
                    IconButton(onClick = { showGuideDialog = true }) {
                        Icon(
                            Icons.AutoMirrored.Rounded.HelpOutline,
                            contentDescription = "Setup guide",
                            tint = TextSecondaryDark
                        )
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
            val isOnline = liveState.route != ConnectionRoute.OFFLINE
            val caps = liveState.status?.capabilities

            PullToRefreshBox(
                isRefreshing = liveState.isChecking,
                onRefresh = { vm.refreshSelected() },
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                // 1. Tactical Hero Card (Status + Live CPU/RAM Telemetry + Offline Wake CTA + Timer Banner)
                TacticalHeroCard(
                    profile = selectedPc,
                    live = liveState,
                    onWakeClick = { vm.wakePc(selectedPc) },
                    onCancelTimer = {
                        vm.triggerPowerAction(selectedPc, PowerAction.CANCEL_SHUTDOWN, 0L)
                    }
                )

                // 2. Compact 2x3 Radial-Glow Power Controls Grid
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        TacticalActionTile(
                            title = "Lock",
                            subtitle = "Instant",
                            icon = Icons.Rounded.Lock,
                            accent = IndigoAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.LOCK, 0L) }
                        )
                        TacticalActionTile(
                            title = "Sleep",
                            subtitle = "Suspend",
                            icon = Icons.Rounded.Bedtime,
                            accent = CyanAccent,
                            enabled = isOnline && (caps?.sleep != false),
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.SLEEP, 0L) }
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        TacticalActionTile(
                            title = "Hibernate",
                            subtitle = if (caps?.hibernate == false) "Disabled" else "Disk state",
                            icon = Icons.Rounded.NightsStay,
                            accent = PurpleAccent,
                            enabled = isOnline && (caps?.hibernate != false),
                            modifier = Modifier.weight(1f),
                            onClick = { dispatchWithOptionalBiometrics(selectedPc, PowerAction.HIBERNATE, 0L) }
                        )
                        TacticalActionTile(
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
                        TacticalActionTile(
                            title = "BIOS / UEFI",
                            subtitle = "Firmware",
                            icon = Icons.Rounded.Memory,
                            accent = OrangeAccent,
                            enabled = isOnline,
                            modifier = Modifier.weight(1f),
                            onClick = { pendingConfirmAction = PowerAction.RESTART_UEFI to 0L }
                        )
                        TacticalActionTile(
                            title = "Wake",
                            subtitle = "Magic packet",
                            icon = Icons.Rounded.WifiTethering,
                            accent = EmeraldAccent,
                            enabled = true,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.wakePc(selectedPc) }
                        )
                    }
                }

                // 3. 1-Tap Quick Shutdown Timer Strip
                QuickTimerStrip(
                    enabled = isOnline,
                    onQuickSchedule = { mins ->
                        dispatchWithOptionalBiometrics(selectedPc, PowerAction.SHUTDOWN, mins * 60L)
                    },
                    onCustomClick = { showTimerDialog = true }
                )

                // 4. Full-Width Critical Power Dock (Graceful | Force switch + Draggable Slider)
                CriticalPowerDock(
                    enabled = isOnline,
                    isForceMode = isForceMode,
                    onModeChange = { isForceMode = it },
                    onSlideConfirmed = {
                        val action = if (isForceMode) PowerAction.FORCE_SHUTDOWN else PowerAction.SHUTDOWN
                        isForceMode = false // Safety auto-reset back to Graceful after trigger
                        dispatchWithOptionalBiometrics(selectedPc, action, 0L)
                    }
                )

                Spacer(modifier = Modifier.height(6.dp))
                }
            }
        }
    }

    if (showQrDialog) {
        QrPairingDialog(
            isPairing = isPairing,
            onDismiss = { showQrDialog = false },
            onQrPayloadDetected = { raw ->
                vm.pairFromQrText(raw) { showQrDialog = false }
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
                Text("Send '${action.label}' to ${selectedPc.name}?")
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingConfirmAction = null
                        dispatchWithOptionalBiometrics(selectedPc, action, delaySec)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AmberAccent, contentColor = Color(0xFF1F1200))
                ) {
                    Text(action.label, fontWeight = FontWeight.Bold)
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
private fun TacticalHeroCard(
    profile: PcProfile,
    live: PcLiveState,
    onWakeClick: () -> Unit,
    onCancelTimer: () -> Unit
) {
    val badgeColor = routeAccentColor(live.route)
    val isOffline = live.route == ConnectionRoute.OFFLINE
    val hostIp = live.discoveredLanIp ?: profile.lanHost
    val hostnameSub = live.status?.pcName?.takeIf { it.isNotBlank() && it != profile.name }

    // 5-second auto-hiding peek state when Privacy Mode ("Hide IP & MAC") is enabled
    var peekTrigger by remember(profile.id, profile.hideNetworkInfo) { mutableIntStateOf(0) }
    var peekSecondsLeft by remember(profile.id, profile.hideNetworkInfo) { mutableIntStateOf(0) }
    LaunchedEffect(peekTrigger) {
        if (peekTrigger == 0) return@LaunchedEffect
        val anchorMs = SystemClock.elapsedRealtime()
        while (true) {
            val elapsed = ((SystemClock.elapsedRealtime() - anchorMs) / 1000L).toInt()
            val rem = (5 - elapsed).coerceAtLeast(0)
            peekSecondsLeft = rem
            if (rem == 0) break
            delay(250L)
        }
    }
    val showSensitiveNet = !profile.hideNetworkInfo || peekSecondsLeft > 0

    val serverUptime = live.status?.uptimeSeconds
    var liveUptimeSeconds by remember(serverUptime) { mutableLongStateOf(serverUptime ?: 0L) }
    LaunchedEffect(serverUptime, isOffline) {
        if (isOffline || serverUptime == null) return@LaunchedEffect
        val anchorMs = SystemClock.elapsedRealtime()
        while (true) {
            val elapsedSecs = (SystemClock.elapsedRealtime() - anchorMs) / 1000L
            liveUptimeSeconds = serverUptime + elapsedSecs
            delay(500L)
        }
    }

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceDark),
        border = BorderStroke(1.dp, BorderSubtleDark)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Header Row: PC Name + Live Route Pill
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.name,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(enabled = profile.hideNetworkInfo) { peekTrigger += 1 }
                            .padding(vertical = 2.dp)
                    ) {
                        if (showSensitiveNet) {
                            Text(
                                text = buildString {
                                    if (hostnameSub != null) {
                                        append(hostnameSub)
                                        append(" · ")
                                    }
                                    append(hostIp)
                                },
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = TextSecondaryDark
                            )
                            if (profile.hideNetworkInfo && peekSecondsLeft > 0) {
                                Text(
                                    text = "(${peekSecondsLeft}s)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyanAccent,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        } else {
                            val networkLabel = when (live.route) {
                                ConnectionRoute.WAN -> "Protected WAN"
                                ConnectionRoute.LAN -> "Private LAN"
                                ConnectionRoute.OFFLINE -> "Private network"
                            }
                            Text(
                                text = buildString {
                                    if (hostnameSub != null) {
                                        append(hostnameSub)
                                        append(" · ")
                                    }
                                    append(networkLabel)
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondaryDark
                            )
                        }
                    }
                }

                if (live.isChecking) {
                    CircularProgressIndicator(
                        modifier = Modifier
                            .padding(top = 4.dp)
                            .size(18.dp),
                        strokeWidth = 2.dp,
                        color = badgeColor
                    )
                } else {
                    Surface(
                        color = badgeColor.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.45f))
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(badgeColor)
                            )
                            Text(
                                text = live.route.label,
                                style = MaterialTheme.typography.labelSmall,
                                color = badgeColor,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }

            // Offline Expanded Hero Wake CTA
            AnimatedVisibility(visible = isOffline) {
                Button(
                    onClick = onWakeClick,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = EmeraldAccent,
                        contentColor = Color(0xFF04220F)
                    )
                ) {
                    Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Wake ${profile.name}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                }
            }

            // Live CPU & RAM Telemetry Bars (when Online and supported by pcon-agent v0.2+)
            val telemetry = live.status?.telemetry
            if (!isOffline && telemetry != null) {
                TelemetryRow(telemetry = telemetry)
            }

            // Compact Metadata Footer: Uptime, MAC, TLS badge
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (!isOffline && live.status != null) {
                        Text(
                            text = "Up ${formatDuration(liveUptimeSeconds)}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = TextSecondaryDark
                        )
                    } else if (showSensitiveNet) {
                        Text(
                            text = profile.macAddress,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = TextSecondaryDark
                        )
                    } else {
                        Text(
                            text = "Network hidden · tap to peek",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondaryDark,
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .clickable { peekTrigger += 1 }
                                .padding(vertical = 2.dp)
                        )
                    }
                    if (live.status?.dryRun == true) {
                        Text(
                            text = "DRY-RUN",
                            style = MaterialTheme.typography.labelSmall,
                            color = AmberAccent,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                Surface(
                    color = SurfaceVariantDark,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, BorderSubtleDark)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = EmeraldAccent,
                            modifier = Modifier.size(12.dp)
                        )
                        Text(
                            text = "TLS · ECDSA",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondaryDark
                        )
                    }
                }
            }

            // Active Scheduled Timer Banner with smooth monotonic 1-second local tick
            val pending = live.status?.pendingAction
            if (pending != null) {
                var displayRemaining by remember(pending.action, pending.executeAtUnix, pending.remainingSeconds) {
                    mutableLongStateOf(pending.remainingSeconds)
                }
                LaunchedEffect(pending.action, pending.executeAtUnix, pending.remainingSeconds) {
                    val anchorMs = SystemClock.elapsedRealtime()
                    while (true) {
                        val elapsedSecs = (SystemClock.elapsedRealtime() - anchorMs) / 1000L
                        val rem = (pending.remainingSeconds - elapsedSecs).coerceAtLeast(0L)
                        displayRemaining = rem
                        if (rem == 0L) break
                        delay(500L)
                    }
                }
                Surface(
                    color = AmberAccent.copy(alpha = 0.14f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, AmberAccent.copy(alpha = 0.48f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Schedule,
                                contentDescription = null,
                                tint = AmberAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = "${pending.action.label} in ${formatDuration(displayRemaining)}",
                                style = MaterialTheme.typography.labelMedium,
                                color = AmberAccent,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        TextButton(
                            onClick = onCancelTimer,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                        ) {
                            Icon(Icons.Rounded.Cancel, null, tint = RedAccent, modifier = Modifier.size(16.dp))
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
private fun TelemetryRow(telemetry: SystemTelemetry) {
    val cpuFraction by animateFloatAsState(
        targetValue = (telemetry.cpuPercent / 100f).coerceIn(0f, 1f),
        animationSpec = tween(450),
        label = "cpuBar"
    )
    val ramRatioRaw = if (telemetry.ramTotalMb > 0) {
        telemetry.ramUsedMb.toFloat() / telemetry.ramTotalMb.toFloat()
    } else {
        0f
    }
    val ramFraction by animateFloatAsState(
        targetValue = ramRatioRaw.coerceIn(0f, 1f),
        animationSpec = tween(450),
        label = "ramBar"
    )

    val cpuColor = when {
        telemetry.cpuPercent >= 85f -> RedAccent
        telemetry.cpuPercent >= 65f -> AmberAccent
        else -> EmeraldAccent
    }
    val ramUsedGb = telemetry.ramUsedMb / 1024.0
    val ramTotalGb = telemetry.ramTotalMb / 1024.0

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // CPU Bar
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("CPU", style = MaterialTheme.typography.labelSmall, color = TextSecondaryDark)
                Text(
                    text = String.format(Locale.US, "%.0f%%", telemetry.cpuPercent),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = cpuColor
                )
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp))
                    .background(SurfaceVariantDark)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxHeight()
                        .fillMaxWidth(fraction = cpuFraction.coerceAtLeast(0.02f))
                        .clip(RoundedCornerShape(3.dp))
                        .background(cpuColor)
                )
            }
        }

        // RAM Bar
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("RAM", style = MaterialTheme.typography.labelSmall, color = TextSecondaryDark)
                Text(
                    text = String.format(Locale.US, "%.1f / %.0fG", ramUsedGb, ramTotalGb),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = CyanAccent
                )
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp))
                    .background(SurfaceVariantDark)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxHeight()
                        .fillMaxWidth(fraction = ramFraction.coerceAtLeast(0.02f))
                        .clip(RoundedCornerShape(3.dp))
                        .background(CyanAccent)
                )
            }
        }
    }
}

@Composable
private fun TacticalActionTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accent: Color,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val tileAlpha = if (enabled) 1f else 0.36f
    val shape = RoundedCornerShape(16.dp)
    val glowBrush = Brush.radialGradient(
        colors = listOf(
            accent.copy(alpha = 0.18f),
            SurfaceDark
        ),
        center = Offset(36f, 36f),
        radius = 260f
    )

    Box(
        modifier = modifier
            .alpha(tileAlpha)
            .clip(shape)
            .background(glowBrush)
            .border(
                width = 1.dp,
                color = if (enabled) accent.copy(alpha = 0.28f) else BorderSubtleDark,
                shape = shape
            )
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 13.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(11.dp))
                    .background(accent.copy(alpha = 0.16f))
                    .border(1.dp, accent.copy(alpha = 0.30f), RoundedCornerShape(11.dp)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = title,
                    tint = accent,
                    modifier = Modifier.size(20.dp)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondaryDark,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun QuickTimerStrip(
    enabled: Boolean,
    onQuickSchedule: (Long) -> Unit,
    onCustomClick: () -> Unit
) {
    val presets = listOf(15L to "15m", 30L to "30m", 60L to "1h", 120L to "2h")

    Card(
        modifier = Modifier.alpha(if (enabled) 1f else 0.38f),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceDark),
        border = BorderStroke(1.dp, BorderSubtleDark)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "QUICK SHUTDOWN TIMER",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = TextSecondaryDark
                )
                Text(
                    text = "Custom ▾",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = EmeraldAccent,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(enabled = enabled, onClick = onCustomClick)
                        .padding(horizontal = 6.dp, vertical = 2.dp)
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                presets.forEach { (mins, label) ->
                    Surface(
                        onClick = { if (enabled) onQuickSchedule(mins) },
                        enabled = enabled,
                        color = SurfaceVariantDark,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BorderSubtleDark),
                        modifier = Modifier.weight(1f)
                    ) {
                        Box(
                            modifier = Modifier.padding(vertical = 9.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CriticalPowerDock(
    enabled: Boolean,
    isForceMode: Boolean,
    onModeChange: (Boolean) -> Unit,
    onSlideConfirmed: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF0E131D)),
        border = BorderStroke(
            width = 1.dp,
            color = if (isForceMode && enabled) OrangeAccent.copy(alpha = 0.45f) else BorderSubtleDark
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "CRITICAL POWER",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = TextSecondaryDark
                )

                // Graceful | Force segmented toggle pill
                Surface(
                    color = SurfaceDark,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BorderSubtleDark)
                ) {
                    Row(modifier = Modifier.padding(3.dp)) {
                        ModePill(
                            label = "Graceful",
                            selected = !isForceMode,
                            activeBg = RedAccent.copy(alpha = 0.24f),
                            activeText = Color(0xFFFECACA),
                            onClick = { onModeChange(false) }
                        )
                        ModePill(
                            label = "Force",
                            selected = isForceMode,
                            activeBg = RedAccent,
                            activeText = Color.White,
                            onClick = { onModeChange(true) }
                        )
                    }
                }
            }

            SlideToShutdownTrack(
                isForceMode = isForceMode,
                enabled = enabled,
                onConfirmed = onSlideConfirmed
            )
        }
    }
}

@Composable
private fun ModePill(
    label: String,
    selected: Boolean,
    activeBg: Color,
    activeText: Color,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(7.dp))
            .background(if (selected) activeBg else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) activeText else TextSecondaryDark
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
            text = "Wake, monitor CPU/RAM, sleep, lock, restart, or shut down your Windows PC with pinned TLS and hardware-backed cryptographic signing.",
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
            Text("Windows & Router Setup Guide")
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

private fun routeAccentColor(route: ConnectionRoute): Color = when (route) {
    ConnectionRoute.LAN -> EmeraldAccent
    ConnectionRoute.WAN -> CyanAccent
    ConnectionRoute.OFFLINE -> Color(0xFF64748B)
}

private fun formatDuration(totalSeconds: Long): String {
    val s = totalSeconds.coerceAtLeast(0L)
    val hours = s / 3600
    val minutes = (s % 3600) / 60
    val seconds = s % 60
    return when {
        hours > 0 -> String.format(Locale.US, "%dh %02dm %02ds", hours, minutes, seconds)
        minutes > 0 -> String.format(Locale.US, "%dm %02ds", minutes, seconds)
        else -> "${seconds}s"
    }
}
