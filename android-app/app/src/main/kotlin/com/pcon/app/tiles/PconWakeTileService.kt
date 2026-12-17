package com.pcon.app.tiles

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import com.pcon.app.data.PcRepository
import com.pcon.app.network.PconApiClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Android Quick Settings Tile ("Wake PC (PCON)") — pull down the notification shade and tap once to wake your default PC.
 */
class PconWakeTileService : TileService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartListening() {
        super.onStartListening()
        val pc = PcRepository(applicationContext).firstProfile()
        qsTile?.apply {
            state = if (pc != null) Tile.STATE_INACTIVE else Tile.STATE_UNAVAILABLE
            label = pc?.let { "Wake ${it.name}" } ?: "PCON Wake"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                subtitle = if (pc != null) "Tap to wake" else "Pair a PC first"
            }
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val pc = PcRepository(applicationContext).firstProfile()
        if (pc == null) {
            Toast.makeText(applicationContext, "Open PCON to pair a PC first", Toast.LENGTH_SHORT).show()
            return
        }

        qsTile?.apply {
            state = Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                subtitle = "Sending wake..."
            }
            updateTile()
        }

        val onWifi = isOnWifi(applicationContext)
        scope.launch {
            val result = PconApiClient.shared.wakePc(pc, onWifi = onWifi)
            withContext(Dispatchers.Main) {
                val msg = result.getOrElse { it.message ?: "Wake failed" }
                Toast.makeText(applicationContext, msg, Toast.LENGTH_SHORT).show()
                qsTile?.apply {
                    state = Tile.STATE_INACTIVE
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        subtitle = if (result.isSuccess) "Wake sent" else "Failed"
                    }
                    updateTile()
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }

    private fun isOnWifi(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
        val net = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}
