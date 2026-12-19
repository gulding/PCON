package com.pcon.app.widget

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicInteger

/**
 * Invisible, zero-animation, 1x1 foreground trampoline Activity launched by PCON widget buttons.
 *
 * On Android 15/16 (targetSdk 36) and Xiaomi HyperOS, BroadcastReceiver.onReceive() / goAsync()
 * does not grant foreground network privileges and raw sockets fail immediately with EPERM while
 * background Toasts are suppressed. Running widget button clicks through this excluded-from-recents
 * Activity (in its own empty taskAffinity so MainActivity is never pulled forward) gives full
 * foreground network access and reliable Toasts with zero visible UI flash.
 */
class WidgetActionActivity : Activity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val inFlight = AtomicInteger(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        disableTransitions()
        window.apply {
            setLayout(1, 1)
            addFlags(
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL
            )
            setDimAmount(0f)
        }
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent != null) {
            handleIntent(intent)
        }
    }

    private fun handleIntent(intent: Intent) {
        val action = intent.action
        val token = intent.getStringExtra(PconTacticalWidget.EXTRA_TOKEN)
        if (action == null || !PconTacticalWidget.verifyWidgetToken(applicationContext, token)) {
            if (inFlight.get() <= 0) finishSilently()
            return
        }

        val appCtx = applicationContext
        inFlight.incrementAndGet()
        scope.launch {
            try {
                withTimeoutOrNull(9000L) {
                    withContext(Dispatchers.IO) {
                        PconTacticalWidget.executeAction(appCtx, action)
                    }
                }
            } finally {
                if (inFlight.decrementAndGet() <= 0) {
                    finishSilently()
                }
            }
        }
    }

    private fun finishSilently() {
        if (!isFinishing) {
            finish()
        }
        disableTransitions()
    }

    @Suppress("DEPRECATION")
    private fun disableTransitions() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_OPEN, 0, 0)
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
        } else {
            overridePendingTransition(0, 0)
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
