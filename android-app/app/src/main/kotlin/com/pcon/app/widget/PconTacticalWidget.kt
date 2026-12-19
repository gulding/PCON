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
import com.pcon.app.model.PendingAction
import com.pcon.app.model.PowerAction
import com.pcon.app.model.StatusResponse
import com.pcon.app.network.PconApiClient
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
 * - Live PC status pill, CPU & RAM progress bars (or Offline Wake CTA / Active Timer Cancel bar)
 * - 1-tap Wake, Sleep, 30m Off, and 10-second Cancelable Shutdown
 * - Button taps launch WidgetActionActivity (invisible foreground trampoline) so Android 15/16
 *   and Xiaomi HyperOS grant full network access instead of throwing background EPERM errors.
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
            if (!verifyWidgetToken(context.applicationContext, intent.getStringExtra(EXTRA_TOKEN))) {
                return
            }
            val pendingResult = goAsync()
            val appCtx = context.applicationContext
            widgetScope.launch {
                try {
                    executeAction(appCtx, action!!)
                } finally {
                    pendingResult.finish()
                }
            }
            return
        }
        super.onReceive(context, intent)
    }

    companion object {
        private const val ACTION_REFRESH = "com.pcon.app.widget.ACTION_REFRESH"
        private const val ACTION_WAKE = "com.pcon.app.widget.ACTION_WAKE"
        private const val ACTION_SLEEP = "com.pcon.app.widget.ACTION_SLEEP"
        private const val ACTION_TIMER_30 = "com.pcon.app.widget.ACTION_TIMER_30"
        private const val ACTION_SHUTDOWN_10 = "com.pcon.app.widget.ACTION_SHUTDOWN_10"
        private const val ACTION_CANCEL_TIMER = "com.pcon.app.widget.ACTION_CANCEL_TIMER"
        internal const val EXTRA_TOKEN = "pcon_widget_token"
        private const val SHUTDOWN_GRACE_SECONDS = 10L

        private val CUSTOM_ACTIONS = setOf(
            ACTION_REFRESH,
            ACTION_WAKE,
            ACTION_SLEEP,
            ACTION_TIMER_30,
            ACTION_SHUTDOWN_10,
            ACTION_CANCEL_TIMER
        )

        private val widgetScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val sharedApiClient: PconApiClient get() = PconApiClient.shared

        @Volatile
        private var cachedToken: String? = null

        @Volatile
        private var lastStatus: StatusResponse? = null

        @Volatile
        private var activeShutdownExecuteAtUnix: Long = 0L

        @Volatile
        private var postCountdownJob: Job? = null

        private fun cancelPostCountdownWatcher() {
            activeShutdownExecuteAtUnix = 0L
            postCountdownJob?.cancel()
            postCountdownJob = null
        }

        private fun scheduleShortCountdownCompletion(
            context: Context,
            pc: PcProfile,
            executeAtUnix: Long,
            delaySeconds: Long
        ) {
            cancelPostCountdownWatcher()
            activeShutdownExecuteAtUnix = executeAtUnix
            val appCtx = context.applicationContext
            postCountdownJob = widgetScope.launch {
                // Wait slightly past 00:00 so the Chronometer cleanly reaches 00:00 and flips to Offline
                // instead of counting into negative values (-00:01, -00:02...)
                delay((delaySeconds + 1L) * 1000L)
                if (activeShutdownExecuteAtUnix == executeAtUnix) {
                    activeShutdownExecuteAtUnix = 0L
                    renderAll(appCtx, pc, ConnectionRoute.OFFLINE, null)
                }
            }
        }

        internal fun verifyWidgetToken(context: Context, suppliedToken: String?): Boolean {
            if (suppliedToken.isNullOrBlank()) return false
            return suppliedToken == getOrCreateWidgetToken(context.applicationContext)
        }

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

        internal suspend fun executeAction(context: Context, action: String) {
            val pc = PcRepository(context).firstProfile()
            if (pc == null) {
                renderAll(context, null, ConnectionRoute.OFFLINE, null)
                showToast(context, "Open PCON to pair a PC first")
                return
            }

            when (action) {
                ACTION_REFRESH -> {
                    refreshAndRender(context, showToast = false)
                }

                ACTION_WAKE -> {
                    val res = sharedApiClient.wakePc(pc, onWifi = isOnWifi(context))
                    showToast(context, res.getOrElse { it.message ?: "Wake failed" })
                    delay(2000L)
                    refreshAndRender(context, showToast = false)
                }

                ACTION_SLEEP -> {
                    sendPowerAndUpdate(context, pc, PowerAction.SLEEP, 0L)
                }

                ACTION_TIMER_30 -> {
                    sendPowerAndUpdate(context, pc, PowerAction.SHUTDOWN, 30L * 60L)
                }

                ACTION_SHUTDOWN_10 -> {
                    sendPowerAndUpdate(context, pc, PowerAction.SHUTDOWN, SHUTDOWN_GRACE_SECONDS)
                }

                ACTION_CANCEL_TIMER -> {
                    cancelPostCountdownWatcher()
                    sendPowerAndUpdate(context, pc, PowerAction.CANCEL_SHUTDOWN, 0L)
                }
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
            res.onSuccess { (route, resp) ->
                // Immediately show the live countdown Chronometer + Cancel bar with zero delay
                if (resp.scheduled && delaySeconds > 0L) {
                    val nowUnix = System.currentTimeMillis() / 1000L
                    val executeAt = nowUnix + delaySeconds
                    val syntheticPending = PendingAction(
                        action = action,
                        executeAtUnix = executeAt,
                        remainingSeconds = delaySeconds,
                        requestedBy = "Widget"
                    )
                    val optimisticStatus = (lastStatus ?: StatusResponse(
                        pcName = pc.name,
                        uptimeSeconds = 0L,
                        version = ""
                    )).copy(pendingAction = syntheticPending)
                    renderAll(context, pc, route, optimisticStatus)
                    if (delaySeconds <= 15L && action == PowerAction.SHUTDOWN) {
                        scheduleShortCountdownCompletion(context, pc, executeAt, delaySeconds)
                    }
                    val toastMsg = if (delaySeconds <= 15L) {
                        "Shutdown in ${delaySeconds}s — tap Cancel to abort"
                    } else {
                        resp.detail
                    }
                    showToast(context, toastMsg)
                    return
                }

                cancelPostCountdownWatcher()
                showToast(context, resp.detail)
                delay(350L)
                refreshAndRender(context, showToast = false)
            }.onFailure { err ->
                showToast(context, "${action.label} failed: ${err.message ?: "PC unreachable"}")
                refreshAndRender(context, showToast = false)
            }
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

        /**
         * Immediately pushes live state from PconViewModel or widget refresh to all placed 4x2 widgets.
         */
        fun renderAll(
            context: Context,
            profile: PcProfile?,
            route: ConnectionRoute,
            status: StatusResponse?
        ) {
            if (status?.pendingAction == null) {
                cancelPostCountdownWatcher()
            }
            lastStatus = if (profile != null) status else null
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
                rv.setChronometer(R.id.widget_timer_chronometer, SystemClock.elapsedRealtime(), null, false)
                rv.setViewVisibility(R.id.widget_slot_offline_wake, View.VISIBLE)
                rv.setTextViewText(R.id.widget_slot_offline_wake, "Tap to Pair Windows PC")
                rv.setOnClickPendingIntent(R.id.widget_slot_offline_wake, openAppIntent)

                styleButtons(context, rv, online = false, hasProfile = false)
                return rv
            }

            val isOnline = route != ConnectionRoute.OFFLINE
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

            // Middle dynamic slot: Offline Wake -> Active Timer -> Telemetry Bars
            when {
                !isOnline -> {
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                    rv.setChronometer(R.id.widget_timer_chronometer, SystemClock.elapsedRealtime(), null, false)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.VISIBLE)
                    rv.setTextViewText(R.id.widget_slot_offline_wake, "Wake ${profile.name}")
                    rv.setOnClickPendingIntent(
                        R.id.widget_slot_offline_wake,
                        actionPendingIntent(context, ACTION_WAKE, 102)
                    )
                }

                pending != null -> {
                    rv.setViewVisibility(R.id.widget_slot_telemetry, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.GONE)
                    rv.setViewVisibility(R.id.widget_slot_timer, View.VISIBLE)
                    val baseElapsedMs = SystemClock.elapsedRealtime() + pending.remainingSeconds.coerceAtLeast(0L) * 1000L
                    rv.setChronometerCountDown(R.id.widget_timer_chronometer, true)
                    rv.setChronometer(
                        R.id.widget_timer_chronometer,
                        baseElapsedMs,
                        "${pending.action.label} in %s",
                        true
                    )
                    rv.setOnClickPendingIntent(
                        R.id.widget_btn_cancel_timer,
                        actionPendingIntent(context, ACTION_CANCEL_TIMER, 106)
                    )
                }

                else -> {
                    rv.setViewVisibility(R.id.widget_slot_timer, View.GONE)
                    rv.setChronometer(R.id.widget_timer_chronometer, SystemClock.elapsedRealtime(), null, false)
                    rv.setViewVisibility(R.id.widget_slot_offline_wake, View.GONE)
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

            styleButtons(context, rv, online = isOnline, hasProfile = true)
            return rv
        }

        private fun styleButtons(
            context: Context,
            rv: RemoteViews,
            online: Boolean,
            hasProfile: Boolean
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

                // 4. 10s Cancelable Shutdown
                rv.setInt(R.id.widget_btn_shutdown, "setBackgroundResource", R.drawable.bg_widget_btn_red)
                rv.setTextColor(R.id.widget_btn_shutdown, Color.parseColor("#F87171"))
                rv.setOnClickPendingIntent(
                    R.id.widget_btn_shutdown,
                    actionPendingIntent(context, ACTION_SHUTDOWN_10, 204)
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
                rv.setOnClickPendingIntent(R.id.widget_btn_shutdown, openApp)
            }
        }

        /**
         * Launches the invisible 1x1 WidgetActionActivity so Android 15+/HyperOS elevates the process
         * to foreground before opening LAN/Relay sockets (prevents background EPERM failures).
         */
        private fun actionPendingIntent(context: Context, action: String, reqCode: Int): PendingIntent {
            val intent = Intent(context, WidgetActionActivity::class.java).apply {
                this.action = action
                putExtra(EXTRA_TOKEN, getOrCreateWidgetToken(context))
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_NO_ANIMATION or
                    Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
            }
            return PendingIntent.getActivity(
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
    }
}
