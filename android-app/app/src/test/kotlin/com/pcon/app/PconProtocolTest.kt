package com.pcon.app

import com.pcon.app.crypto.PconCrypto
import com.pcon.app.network.WolSender
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.AEADBadTagException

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

    @Test
    fun relayE2eeEnvelopeRoundtripAndAadTamperRejection() {
        val rng = SecureRandom()
        val key1 = Base64.getEncoder().encodeToString(ByteArray(32).also { rng.nextBytes(it) })
        val key2 = Base64.getEncoder().encodeToString(ByteArray(32).also { rng.nextBytes(it) })
        val roomId = "0123456789abcdef0123456789abcdef"
        val reqId = "req-test-12345"
        val deviceId = "550e8400-e29b-41d4-a716-446655440000"
        val plaintext = """{"method":"GET","path":"/api/v1/status"}""".toByteArray(Charsets.UTF_8)

        assertEquals(
            "pcon-relay-v1|req|$roomId|$reqId|$deviceId",
            String(PconCrypto.relayAad("req", roomId, reqId, deviceId), Charsets.UTF_8)
        )

        val env = PconCrypto.encryptRelayEnvelope(key1, "req", roomId, reqId, deviceId, plaintext)
        val decrypted = PconCrypto.decryptRelayEnvelope(key1, "req", roomId, env)
        assertArrayEquals(plaintext, decrypted)

        // Wrong key must fail GCM tag verification
        assertThrows(AEADBadTagException::class.java) {
            PconCrypto.decryptRelayEnvelope(key2, "req", roomId, env)
        }
        // Reflection attack (direction req -> res) must fail AAD verification
        assertThrows(AEADBadTagException::class.java) {
            PconCrypto.decryptRelayEnvelope(key1, "res", roomId, env)
        }
        // Swapped deviceId must fail AAD verification
        assertThrows(AEADBadTagException::class.java) {
            PconCrypto.decryptRelayEnvelope(key1, "req", roomId, env.copy(deviceId = "other-device"))
        }
    }
}
