package com.pcon.app

import com.pcon.app.crypto.PconCrypto
import com.pcon.app.network.WolSender
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class PconProtocolTest {

    @Test
    fun canonicalPayloadMatchesRustProtocolSpec() {
        val body = """{"action":"sleep","delay_seconds":0}""".toByteArray(Charsets.UTF_8)
        val payload = String(
            PconCrypto.canonicalSigningPayload(
                method = "post",
                pathAndQuery = "/api/v1/power",
                timestampSeconds = 1765891200L,
                nonce = "550e8400-e29b-41d4-a716-446655440000",
                body = body
            ),
            Charsets.UTF_8
        )
        val expectedHash = PconCrypto.sha256Hex(body)
        val expected = "POST\n/api/v1/power\n1765891200\n550e8400-e29b-41d4-a716-446655440000\n$expectedHash"
        assertEquals(expected, payload)
    }

    @Test
    fun emptyBodySha256MatchesStandardVector() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            PconCrypto.sha256Hex(ByteArray(0))
        )
    }

    @Test
    fun wolMagicPacketIs102BytesWith16MacRepetitions() {
        val mac = WolSender.parseMac("aa:bb:cc:11:22:33")
        assertEquals("AA:BB:CC:11:22:33", WolSender.normalizeMac("aa-bb-cc-11-22-33"))

        val packet = WolSender.buildMagicPacket(mac)
        assertEquals(102, packet.size)
        for (i in 0 until 6) {
            assertEquals(0xFF.toByte(), packet[i])
        }
        for (rep in 0 until 16) {
            val slice = packet.copyOfRange(6 + rep * 6, 6 + (rep + 1) * 6)
            assertArrayEquals(mac, slice)
        }
    }
}
