package com.pcon.app.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import okhttp3.OkHttpClient
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

object PconCrypto {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private val privateKeyCache = ConcurrentHashMap<String, PrivateKey>()

    fun sha256Bytes(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun sha256Hex(data: ByteArray): String =
        sha256Bytes(data).joinToString("") { "%02x".format(Locale.US, it) }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim().lowercase(Locale.US)
        require(clean.length % 2 == 0) { "Invalid hex string length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    /**
     * Exact canonical payload matching Rust `pcon_protocol::canonical_signing_payload`.
     */
    fun canonicalSigningPayload(
        method: String,
        pathAndQuery: String,
        timestampSeconds: Long,
        nonce: String,
        body: ByteArray
    ): ByteArray {
        val bodyHash = sha256Hex(body)
        val canonical = "${method.uppercase(Locale.US)}\n$pathAndQuery\n$timestampSeconds\n$nonce\n$bodyHash"
        return canonical.toByteArray(Charsets.UTF_8)
    }

    /**
     * Generates or loads a hardware-backed ECDSA P-256 keypair inside Android Keystore.
     * The private key never leaves the device's secure hardware.
     */
    fun ensureKeyPair(alias: String): PublicKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getCertificate(alias)?.publicKey
        if (existing != null) return existing

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        kpg.initialize(spec)
        return kpg.generateKeyPair().public
    }

    /**
     * Standard X.509 SPKI DER public key in Base64, directly parsed by Rust `p256::PublicKey::from_public_key_der`.
     */
    fun publicKeySpkiBase64(alias: String): String {
        val pubKey = ensureKeyPair(alias)
        return Base64.encodeToString(pubKey.encoded, Base64.NO_WRAP)
    }

    /**
     * Signs canonical request bytes using Android Keystore ECDSA P-256 (ASN.1 DER output, Base64-encoded).
     */
    fun signRequest(
        alias: String,
        method: String,
        pathAndQuery: String,
        timestampSeconds: Long,
        nonce: String,
        body: ByteArray
    ): String {
        val privateKey = privateKeyCache.computeIfAbsent(alias) { keyAlias ->
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            keyStore.getKey(keyAlias, null) as? PrivateKey
                ?: error("Keystore private key not found for alias '$keyAlias'")
        }

        val payload = canonicalSigningPayload(method, pathAndQuery, timestampSeconds, nonce, body)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(payload)
        val derBytes = sig.sign()
        return Base64.encodeToString(derBytes, Base64.NO_WRAP)
    }

    fun deleteKey(alias: String) {
        privateKeyCache.remove(alias)
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    /**
     * Creates an OkHttpClient that strictly pins the leaf X.509 certificate SHA-256 fingerprint.
     * Prevents MITM on LAN and WAN while allowing the PC's LAN/Tailscale IP to roam freely.
     */
    fun createPinnedOkHttpClient(
        expectedCertFingerprintSha256: String,
        connectTimeoutMs: Long = 2000L,
        readTimeoutMs: Long = 5000L
    ): OkHttpClient {
        val expectedBytes = hexToBytes(expectedCertFingerprintSha256)
        require(expectedBytes.size == 32) { "TLS certificate SHA-256 pin must be 64 hex chars" }

        val pinnedTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                throw CertificateException("Client certificates not used")
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) throw CertificateException("Empty server certificate chain")
                val actualBytes = sha256Bytes(chain[0].encoded)
                if (!MessageDigest.isEqual(actualBytes, expectedBytes)) {
                    throw CertificateException("TLS certificate pin mismatch! Possible MITM attack.")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(pinnedTrustManager), SecureRandom())
        }

        val pinnedHostnameVerifier = HostnameVerifier { _, session ->
            val leaf = session.peerCertificates.firstOrNull() as? X509Certificate ?: return@HostnameVerifier false
            val actualBytes = sha256Bytes(leaf.encoded)
            MessageDigest.isEqual(actualBytes, expectedBytes)
        }

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, pinnedTrustManager)
            .hostnameVerifier(pinnedHostnameVerifier)
            .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
            .build()
    }
}
