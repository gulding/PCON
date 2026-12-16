package com.pcon.app.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Locale

object WolSender {

    fun parseMac(mac: String): ByteArray {
        val cleaned = mac.trim().replace(":", "").replace("-", "").replace(".", "")
        require(cleaned.length == 12 && cleaned.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            "Invalid MAC address: '$mac'"
        }
        return ByteArray(6) { i ->
            cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun normalizeMac(mac: String): String {
        val bytes = parseMac(mac)
        return bytes.joinToString(":") { "%02X".format(Locale.US, it) }
    }

    /**
     * Standard 102-byte Wake-on-LAN Magic Packet: 6x 0xFF followed by 16x 6-byte MAC address.
     */
    fun buildMagicPacket(mac: ByteArray): ByteArray {
        require(mac.size == 6) { "MAC address must be 6 bytes" }
        val packet = ByteArray(102)
        for (i in 0 until 6) {
            packet[i] = 0xFF.toByte()
        }
        for (i in 0 until 16) {
            System.arraycopy(mac, 0, packet, 6 + i * 6, 6)
        }
        return packet
    }

    suspend fun sendUdpMagicPacket(
        macAddress: String,
        targetHost: String,
        port: Int = 9,
        broadcast: Boolean = true,
        burstCount: Int = 3
    ) = withContext(Dispatchers.IO) {
        val macBytes = parseMac(macAddress)
        val payload = buildMagicPacket(macBytes)
        val address = InetAddress.getByName(targetHost.trim())

        DatagramSocket().use { socket ->
            socket.broadcast = broadcast
            val datagram = DatagramPacket(payload, payload.size, address, port)
            repeat(burstCount) { idx ->
                socket.send(datagram)
                if (idx + 1 < burstCount) {
                    delay(40)
                }
            }
        }
    }
}
