package com.pcon.app.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.view.View
import android.widget.RemoteViews
import android.widget.Toast
import com.pcon.app.MainActivity
import com.pcon.app.R
import com.pcon.app.data.PcRepository
import com.pcon.app.model.ConnectionRoute
import com.pcon.app.model.PcProfile
import com.pcon.app.model.PowerAction
import com.pcon.app.model.StatusResponse
import com.pcon.app.network.PconApiClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.UUID

/**
 * 4x2 Tactical PCON Home Screen Widget:
 * - Live PC status pill, CPU & RAM progress bars (or Offline Wake CTA / Active Timer / 5s Shutdown Confirm bar)
 * - Quick actions: Wake, Sleep, 30m Off, and Two-Tap Confirm Shutdown
 * - Verified by an app-private token on explicit PendingIntents so external apps cannot spoof actions
 */
class PconTacticalWidget : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        val pendingResult = goAsync()
        widgetScope.launch {
            try {
                refreshAndRender(context.applicationContext, showToast = false)
            } finally {
                pendingResult.finish()
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action in CUSTOM_ACTIONS) {
            // Reject spoofed broadcasts from external apps using app-private token
            val expectedToken = getOrCreateWidgetToken(context.applicationContext)
            val suppliedToken = intent.getStringExtra(EXTRA_TOKEN)
            if (suppliedToken != expectedToken) return

            val pendingResult = goAsync()
            val appCtx = context.applicationContext
            val job = widgetScope.launch {
                try {
                    handleAction(appCtx, action!!)
                } catch (_: CancellationException) {
                    // Normal cancellation when user confirms/cancels before 5s auto-expire
                } finally {
                    pendingResult.finish()
                }
            }
            if (action == ACTION_SHUTDOWN_TAP && !isConfirmArmed()) {
                confirmCountdownJob?.cancel()
                confirmCountdownJob = job
            }
            return
        }
        super.onReceive(context, intent)
    }

    private suspend fun handleAction(context: Context, action: String) {
        val pc = PcRepository(context).firstProfile()
        if (pc == null) {
            clearConfirmState()
            renderAll(context, null, ConnectionRoute.OFFLINE, null)
            showToast(context, "Open PCON to pair a PC first")
            return
        }

        when (action) {
            ACTION_REFRESH -> {
                clearConfirmState()
                refreshAndRender(context, showToast = false)
            }

            ACTION_WAKE -> {
                clearConfirmState()
                val res = sharedApiClient.wakePc(pc, onWifi = isOnWifi(context))
                showToast(context, res.getOrElse { it.message ?: "Wake failed" })
                delay(2500L)
                refreshAndRender(context, showToast = false)
            }

            ACTION_SLEEP -> {
                clearConfirmState()
                sendPowerAndUpdate(context, pc, PowerAction.SLEEP, 0L)
            }

            ACTION_TIMER_30 -> {
                clearConfirmState()
                sendPowerAndUpdate(context, pc, PowerAction.SHUTDOWN, 30L * 60L)
            }

            ACTION_CANCEL_TIMER -> {
                clearConfirmState()
                sendPowerAndUpdate(context, pc, PowerAction.CANCEL_SHUTDOWN, 0L)
            }

            ACTION_SHUTDOWN_TAP -> {
                if (isConfirmArmed()) {
                    // 2nd tap within 5s window -> execute graceful Shutdown
                    clearConfirmState()
                    sendPowerAndUpdate(context, pc, PowerAction.SHUTDOWN, 0L)
                } else {
                    armShutdownConfirm(context, pc)
                }
            }

            ACTION_SHUTDOWN_CONFIRM -> {
                if (isConfirmArmed()) {
                    clearConfirmState()
                    sendPowerAndUpdate(context, pc, PowerAction.SHUTDOWN, 0L)
                } else {
                    // Stale tap after expiry — never execute unexpectedly
                    renderAll(context, pc, effectiveOnlineRoute(), lastStatus)
                }
            }

            ACTION_CANCEL_SHUTDOWN_CONFIRM -> {
                clearConfirmState()
                renderAll(context, pc, effectiveOnlineRoute(), lastStatus)
            }
        }
    }

    /**
     * Arms a 5-second red confirmation bar right inside the widget so accidental thumb taps
     * never shut down the PC. Counts down smoothly and auto-reverts if ignored.
     */
    private suspend fun armShutdownConfirm(context: Context, pc: PcProfile) {
        val armedRoute = effectiveOnlineRoute()
        val expiresAt = SystemClock.elapsedRealtime() + CONFIRM_WINDOW_MS
        shutdownConfirmExpiresAtMs = expiresAt
        renderAll(context, pc, armedRoute, lastStatus)

        // Tick down 5s -> 1s while keeping goAsync() well inside Android's 10s BroadcastReceiver limit
        repeat(5) {
            delay(1000L)
            if (shutdownConfirmExpiresAtMs != expiresAt) return
            if (SystemClock.elapsedRealtime() < expiresAt) {
                renderAll(context, pc, armedRoute, lastStatus)
            }
        }

        if (shutdownConfirmExpiresAtMs == expiresAt) {
            shutdownConfirmExpiresAtMs = 0L
            confirmCountdownJob = null
            renderAll(context, pc, armedRoute, lastStatus)
        }
    }

    private suspend fun sendPowerAndUpdate(
        context: Context,
        pc: PcProfile,
        action: PowerAction,
        delaySeconds: Long
    ) {
        val res = sharedApiClient.sendPowerAction(
            profile = pc,
            action = action,
            delaySeconds = delaySeconds,
            onWifi = shouldTryLan(context)
        )
        val msg = res.fold(
            onSuccess = { (_, resp) -> resp.detail },
            onFailure = { err -> err.message ?: "PC is offline" }
        )
        showToast(context, msg)
        delay(450L)
        refreshAndRender(context, showToast = false)
    }

    private suspend fun refreshAndRender(context: Context, showToast: Boolean) {
        val pc = PcRepository(context).firstProfile()
        if (pc == null) {
            renderAll(context, null, ConnectionRoute.OFFLINE, null)
            return
        }
        val (route, status) = sharedApiClient.fetchStatus(pc, onWifi = shouldTryLan(context))
        renderAll(context, pc, route, status)
        if (showToast) {
            showToast(context, "${pc.name}: ${route.label}")
        }
    }

    private suspend fun showToast(context: Context, msg: String) {
        withContext(Dispatchers.Main) {
            Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
        }
    }

    companion object {
        private const val ACTION_REFRESH = "com.pcon.app.widget.ACTION_REFRESH"
        private const val ACTION_WAKE = "com.pcon.app.widget.ACTION_WAKE"
        private const val ACTION_SLEEP = "com.pcon.app.widget.ACTION_SLEEP"
        private const val ACTION_TIMER_30 = "com.pcon.app.widget.ACTION_TIMER_30"
        private const val ACTION_CANCEL_TIMER = "com.pcon.app.widget.ACTION_CANCEL_TIMER"
        private const val ACTION_SHUTDOWN_TAP = "com.pcon.app.widget.ACTION_SHUTDOWN_TAP"
        private const val ACTION_SHUTDOWN_CONFIRM = "com.pcon.app.widget.ACTION_SHUTDOWN_CONFIRM"
        private const val ACTION_CANCEL_SHUTDOWN_CONFIRM = "com.pcon.app.widget.ACTION_CANCEL_SHUTDOWN_CONFIRM"
        private const val EXTRA_TOKEN = "pcon_widget_token"
        private const val CONFIRM_WINDOW_MS = 5200L

        private val CUSTOM_ACTIONS = setOf(
            ACTION_REFRESH,
            ACTION_WAKE,
            ACTION_SLEEP,
            ACTION_TIMER_30,
            ACTION_CANCEL_TIMER,
            ACTION_SHUTDOWN_TAP,
            ACTION_SHUTDOWN_CONFIRM,
            ACTION_CANCEL_SHUTDOWN_CONFIRM
        )

        private val widgetScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val sharedApiClient: PconApiClient get() = PconApiClient.shared

        @Volatile
        private var cachedToken: String? = null

        @Volatile
        private var lastRoute: ConnectionRoute = ConnectionRoute.OFFLINE

        @Volatile
        private var lastStatus: StatusResponse? = null

        @Volatile
        private var shutdownConfirmExpiresAtMs: Long = 0L

        @Volatile
        private var confirmCountdownJob: Job? = null

        private fun isConfirmArmed(): Boolean =
            SystemClock.elapsedRealtime() < shutdownConfirmExpiresAtMs

        private fun clearConfirmState() {
            shutdownConfirmExpiresAtMs = 0L
            confirmCountdownJob?.cancel()
            confirmCountdownJob = null
        }

        private fun effectiveOnlineRoute(): ConnectionRoute =
            if (lastRoute != ConnectionRoute.OFFLINE) lastRoute else ConnectionRoute.LAN

        private fun getOrCreateWidgetToken(context: Context): String {
            cachedToken?.let { return it }
            synchronized(this) {
                cachedToken?.let { return it }
                val file = File(context.filesDir, "pcon_widget.token")
                val tok = if (file.exists()) {
                    file.readText().trim().ifBlank { UUID.randomUUID().toString() }
                } else {
                    UUID.randomUUID().toString().also { file.writeText(it) }
                }
                cachedToken = tok
                return tok
            }
        }

        /**
         * Immediately pushes live state from PconViewModel or widget refresh to all placed 4x2 widgets.
         */
        fun renderAll(
            context: Context,
            profile: PcProfile?,
            route: ConnectionRoute,
            status: StatusResponse?
        ) {
            if (profile != null) {
                lastRoute = route
                lastStatus = status
            } else {
                lastRoute = ConnectionRoute.OFFLINE
                lastStatus = null
            }

            val manager = AppWidgetManager.getInstance(context)
            val component = ComponentName(context, PconTacticalWidget::class.java)
            val ids = manager.getAppWidgetIds(component)
            if (ids.isEmpty()) return

            val views = buildRemoteViews(context, profile, route, status)
            for (id in ids) {
                manager.updateAppWidget(id, views)
            }
        }

        private fun buildRemoteViews(
            context: Context,
            profile: PcProfile?,
            route: ConnectionRoute,
            status: StatusResponse?
        ): RemoteViews {
            val rv = RemoteViews(context.packageName, R.layout.widget_pcon_tactical)
            val openAppIntent = openAppPendingIntent(context)
            rv.setOnClickPendingIntent(R.id.widget_header_open, openAppIntent)
            rv.setOnClickPendingIntent(R.id.widget_btn_refresh, actionPendingIntent(context, ACTION_REFRESH, 101))

            if (profile == null) {
                rv.setTextViewText(R.id.widget_pc_name, "PCON")
                rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_offline)
                rv.setTextViewText(R.id.widget_status_pill, "Not Paired")
                rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#94A3B8"))
                rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_offline)

                rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                rv.setViewVisibility(R.id.widget_slot_confirm_shutdown, View.GONE)
                rv.setViewVisibility(R.id.widget_slot_offline_wake, View.VISIBLE)
                rv.setTextViewText(R.id.widget_slot_offline_wake, "Tap to Pair Windows PC")
                rv.setOnClickPendingIntent(R.id.widget_slot_offline_wake, openAppIntent)

                styleButtons(context, rv, online = false, hasProfile = false, shutdownArmed = false)
                return rv
            }

            val isOnline = route != ConnectionRoute.OFFLINE
            val confirmArmed = isOnline && isConfirmArmed()
            val pending = status?.pendingAction

            rv.setTextViewText(R.id.widget_pc_name, profile.name)

            // Status Dot & Pill
            when {
                !isOnline -> {
                    rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_offline)
                    rv.setTextViewText(R.id.widget_status_pill, "Offline")
                    rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#94A3B8"))
                    rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_offline)
                }

                confirmArmed -> {
                    rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_danger)
                    rv.setTextViewText(R.id.widget_status_pill, "Confirm Off")
                    rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#FCA5A5"))
                    rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_danger)
                }

                pending != null -> {
                    rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_timer)
                    rv.setTextViewText(R.id.widget_status_pill, "Timer Active")
                    rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#FCD34D"))
                    rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_timer)
                }

                route == ConnectionRoute.WAN || route == ConnectionRoute.RELAY -> {
                    rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_wan)
                    rv.setTextViewText(R.id.widget_status_pill, route.label)
                    rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#38BDF8"))
                    rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_wan)
                }

                else -> {
                    rv.setImageViewResource(R.id.widget_status_dot, R.drawable.dot_widget_online)
                    rv.setTextViewText(R.id.widget_status_pill, "Online · LAN")
                    rv.setTextColor(R.id.widget_status_pill, Color.parseColor("#22C55E"))
                    rv.setInt(R.id.widget_status_pill, "setBackgroundResource", R.drawable.bg_widget_pill_online)
                }
            }

            // Middle dynamic slot: Offline Wake -> Shutdown Confirm -> Active Timer -> Telemetry Bars
            when {
                !isOnline -> {
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_confirm_shutdown, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.VISIBLE)
                    rv.setTextViewText(R.id.widget_slot_offline_wake, "Wake ${profile.name}")
                    rv.setOnClickPendingIntent(
                        R.id.widget_slot_offline_wake,
                        actionPendingIntent(context, ACTION_WAKE, 102)
                    )
                }

                confirmArmed -> {
                    val remainingSecs = ((shutdownConfirmExpiresAtMs - SystemClock.elapsedRealtime() + 700L) / 1000L)
                        .coerceIn(1L, 5L)
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_confirm_shutdown, View.VISIBLE)
                    rv.setTextViewText(R.id.widget_confirm_text, "Shut down PC? (${remainingSecs}s)")
                    rv.setOnClickPendingIntent(
                        R.id.widget_btn_confirm_shutdown,
                        actionPendingIntent(context, ACTION_SHUTDOWN_CONFIRM, 107)
                    )
                    rv.setOnClickPendingIntent(
                        R.id.widget_btn_cancel_shutdown,
                        actionPendingIntent(context, ACTION_CANCEL_SHUTDOWN_CONFIRM, 108)
                    )
                }

                pending != null -> {
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_confirm_shutdown, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_timer, View.VISIBLE)
                    rv.setTextViewText(
                        R.id.widget_timer_text,
                        "${pending.action.label} in ${formatCompactTime(pending.remainingSeconds)}"
                    )
                    rv.setOnClickPendingIntent(
                        R.id.widget_btn_cancel_timer,
                        actionPendingIntent(context, ACTION_CANCEL_TIMER, 106)
                    )
                }

                else -> {
                    rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_confirm_shutdown, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.VISIBLE)

                    val t = status?.telemetry
                    if (t != null) {
                        val cpuInt = t.cpuPercent.toInt().coerceIn(0, 100)
                        val ramPct = if (t.ramTotalMb > 0) {
                            ((t.ramUsedMb * 100L) / t.ramTotalMb).toInt().coerceIn(0, 100)
                        } else {
                            0
                        }
                        val cpuColor = when {
                            cpuInt >= 85 -> Color.parseColor("#EF4444")
                            cpuInt >= 65 -> Color.parseColor("#F59E0B")
                            else -> Color.parseColor("#22C55E")
                        }
                        rv.setTextViewText(R.id.widget_cpu_text, "${cpuInt}%")
                        rv.setTextColor(R.id.widget_cpu_text, cpuColor)
                        rv.setProgressBar(R.id.widget_cpu_bar, 100, cpuInt.coerceAtLeast(2), false)

                        val usedGb = t.ramUsedMb / 1024.0
                        val totalGb = t.ramTotalMb / 1024.0
                        rv.setTextViewText(
                            R.id.widget_ram_text,
                            String.format(Locale.US, "%.1f / %.0fG", usedGb, totalGb)
                        )
                        rv.setProgressBar(R.id.widget_ram_bar, 100, ramPct.coerceAtLeast(2), false)
                    } else {
                        rv.setTextViewText(R.id.widget_cpu_text, "--")
                        rv.setProgressBar(R.id.widget_cpu_bar, 100, 0, false)
                        rv.setTextViewText(R.id.widget_ram_text, "--")
                        rv.setProgressBar(R.id.widget_ram_bar, 100, 0, false)
                    }
                }
            }

            styleButtons(context, rv, online = isOnline, hasProfile = true, shutdownArmed = confirmArmed)
            return rv
        }

        private fun styleButtons(
            context: Context,
            rv: RemoteViews,
            online: Boolean,
            hasProfile: Boolean,
            shutdownArmed: Boolean
        ) {
            val openApp = openAppPendingIntent(context)

            // 1. Wake button (always active whenever a PC is paired)
            if (hasProfile) {
                rv.setInt(R.id.widget_btn_wake, "setBackgroundResource", R.drawable.bg_widget_btn_emerald)
                rv.setTextColor(R.id.widget_btn_wake, Color.parseColor("#22C55E"))
                rv.setOnClickPendingIntent(R.id.widget_btn_wake, actionPendingIntent(context, ACTION_WAKE, 201))
            } else {
                rv.setInt(R.id.widget_btn_wake, "setBackgroundResource", R.drawable.bg_widget_btn_disabled)
                rv.setTextColor(R.id.widget_btn_wake, Color.parseColor("#64748B"))
                rv.setOnClickPendingIntent(R.id.widget_btn_wake, openApp)
            }

            if (online && hasProfile) {
                // 2. Sleep
                rv.setInt(R.id.widget_btn_sleep, "setBackgroundResource", R.drawable.bg_widget_btn_cyan)
                rv.setTextColor(R.id.widget_btn_sleep, Color.parseColor("#38BDF8"))
                rv.setOnClickPendingIntent(R.id.widget_btn_sleep, actionPendingIntent(context, ACTION_SLEEP, 202))

                // 3. 30m Off
                rv.setInt(R.id.widget_btn_timer30, "setBackgroundResource", R.drawable.bg_widget_btn_amber)
                rv.setTextColor(R.id.widget_btn_timer30, Color.parseColor("#F59E0B"))
                rv.setOnClickPendingIntent(R.id.widget_btn_timer30, actionPendingIntent(context, ACTION_TIMER_30, 203))

                // 4. Shutdown (Two-Tap Confirm)
                if (shutdownArmed) {
                    rv.setInt(R.id.widget_btn_shutdown, "setBackgroundResource", R.drawable.bg_widget_btn_red_armed)
                    rv.setTextColor(R.id.widget_btn_shutdown, Color.WHITE)
                    rv.setTextViewText(R.id.widget_btn_shutdown, "Confirm?")
                } else {
                    rv.setInt(R.id.widget_btn_shutdown, "setBackgroundResource", R.drawable.bg_widget_btn_red)
                    rv.setTextColor(R.id.widget_btn_shutdown, Color.parseColor("#F87171"))
                    rv.setTextViewText(R.id.widget_btn_shutdown, "Shutdown")
                }
                rv.setOnClickPendingIntent(
                    R.id.widget_btn_shutdown,
                    actionPendingIntent(context, ACTION_SHUTDOWN_TAP, 204)
                )
            } else {
                val muted = Color.parseColor("#475569")
                rv.setInt(R.id.widget_btn_sleep, "setBackgroundResource", R.drawable.bg_widget_btn_disabled)
                rv.setTextColor(R.id.widget_btn_sleep, muted)
                rv.setOnClickPendingIntent(R.id.widget_btn_sleep, openApp)

                rv.setInt(R.id.widget_btn_timer30, "setBackgroundResource", R.drawable.bg_widget_btn_disabled)
                rv.setTextColor(R.id.widget_btn_timer30, muted)
                rv.setOnClickPendingIntent(R.id.widget_btn_timer30, openApp)

                rv.setInt(R.id.widget_btn_shutdown, "setBackgroundResource", R.drawable.bg_widget_btn_disabled)
                rv.setTextColor(R.id.widget_btn_shutdown, muted)
                rv.setTextViewText(R.id.widget_btn_shutdown, "Shutdown")
                rv.setOnClickPendingIntent(R.id.widget_btn_shutdown, openApp)
            }
        }

        private fun actionPendingIntent(context: Context, action: String, reqCode: Int): PendingIntent {
            val intent = Intent(context, PconTacticalWidget::class.java).apply {
                this.action = action
                putExtra(EXTRA_TOKEN, getOrCreateWidgetToken(context))
            }
            return PendingIntent.getBroadcast(
                context,
                reqCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        private fun openAppPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            return PendingIntent.getActivity(
                context,
                100,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        private fun isOnWifi(context: Context): Boolean {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        }

        private fun shouldTryLan(context: Context): Boolean {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }

        private fun formatCompactTime(totalSeconds: Long): String {
            val s = totalSeconds.coerceAtLeast(0L)
            val h = s / 3600
            val m = (s % 3600) / 60
            val sec = s % 60
            return when {
                h > 0 -> "${h}h ${m}m"
                m > 0 -> "${m}m ${sec}s"
                else -> "${sec}s"
            }
        }
    }
}
