package dev.opentiara.companion

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class HubE2ePublicKey(
    val keyId: String,
    val pubBase64Url: String,
)

/**
 * Application-layer E2E encryption (`tiara-e2e-v1`) compatible byte-for-byte with
 * OpenTiara Node.js core (`src/crypto/e2e.mjs`) and Rust daemon (`tiara-rs/src/crypto.rs`).
 *
 * Uses ephemeral ECDH P-256 (secp256r1) + HKDF-SHA256 + AES-256-GCM with
 * method/path/timestamp/keyId AAD binding. Zero external dependencies (native Android API 28+ & JDK 17).
 */
object TiaraE2eCrypto {
    const val PROTOCOL = "tiara-e2e-v1"
    const val CURVE = "P-256"
    const val CONTENT_TYPE = "application/vnd.opentiara.e2e+json"

    private const val CURVE_NAME = "secp256r1"
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val GCM_TAG_BYTES = 16
    private const val GCM_TAG_BITS = 128

    private val secureRandom = SecureRandom()

    fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Url(encoded: String): ByteArray =
        Base64.getUrlDecoder().decode(encoded)

    fun toUnsigned32Bytes(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        if (raw.size == 32) {
            System.arraycopy(raw, 0, out, 0, 32)
        } else if (raw.size > 32) {
            // Strip leading 0x00 sign byte(s)
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        }
        return out
    }

    fun encodeUncompressedPoint(pubKey: ECPublicKey): ByteArray {
        val x = toUnsigned32Bytes(pubKey.w.affineX)
        val y = toUnsigned32Bytes(pubKey.w.affineY)
        val out = ByteArray(65)
        out[0] = 0x04
        System.arraycopy(x, 0, out, 1, 32)
        System.arraycopy(y, 0, out, 33, 32)
        return out
    }

    fun decodeUncompressedPoint(raw: ByteArray): ECPublicKey {
        require(raw.size == 65 && raw[0] == 0x04.toByte()) {
            "Invalid P-256 uncompressed SEC1 public key"
        }
        val x = BigInteger(1, raw.copyOfRange(1, 33))
        val y = BigInteger(1, raw.copyOfRange(33, 65))
        val params = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec(CURVE_NAME))
        }
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val keySpec = ECPublicKeySpec(ECPoint(x, y), ecSpec)
        return KeyFactory.getInstance("EC").generatePublic(keySpec) as ECPublicKey
    }

    fun computeKeyId(pubUncompressed: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(pubUncompressed)
        val sb = StringBuilder(16)
        for (i in 0 until 8) {
            sb.append(String.format("%02x", digest[i]))
        }
        return sb.toString()
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        // RFC 5869 HKDF-Extract
        val extractMac = Mac.getInstance("HmacSHA256")
        extractMac.init(SecretKeySpec(if (salt.isNotEmpty()) salt else ByteArray(32), "HmacSHA256"))
        val prk = extractMac.doFinal(ikm)

        // RFC 5869 HKDF-Expand
        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < length) {
                val expandMac = Mac.getInstance("HmacSHA256")
                expandMac.init(SecretKeySpec(prk, "HmacSHA256"))
                expandMac.update(t)
                expandMac.update(info)
                expandMac.update(counter.toByte())
                t = expandMac.doFinal()
                val copyLen = minOf(t.size, length - offset)
                System.arraycopy(t, 0, okm, offset, copyLen)
                offset += copyLen
                counter += 1
            }
            return okm
        } finally {
            prk.fill(0)
            t.fill(0)
        }
    }

    fun buildAad(method: String, pathname: String, tsMs: Long, keyId: String): ByteArray =
        "$PROTOCOL|${method.uppercase()}|$pathname|$tsMs|$keyId".toByteArray(Charsets.UTF_8)

    /**
     * Encrypts a JSON string into a `tiara-e2e-v1` JSON envelope string.
     */
    fun encryptEnvelope(
        hubPubBase64Url: String,
        hubKeyId: String,
        method: String,
        pathname: String,
        payloadJson: String,
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        val hubPubRaw = decodeBase64Url(hubPubBase64Url)
        val computedKeyId = computeKeyId(hubPubRaw)
        require(computedKeyId == hubKeyId) {
            "Hub keyId mismatch: expected $computedKeyId, got $hubKeyId"
        }
        val hubPubKey = decodeUncompressedPoint(hubPubRaw)

        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec(CURVE_NAME), secureRandom)
        }
        val ephemeral = kpg.generateKeyPair()
        val epkRaw = encodeUncompressedPoint(ephemeral.public as ECPublicKey)

        val salt = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { secureRandom.nextBytes(it) }

        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(ephemeral.private)
        agreement.doPhase(hubPubKey, true)
        val sharedSecret = agreement.generateSecret()

        var aesKey: ByteArray? = null
        val plaintextBytes = payloadJson.toByteArray(Charsets.UTF_8)
        try {
            val info = "$PROTOCOL:aes-256-gcm:$hubKeyId".toByteArray(Charsets.UTF_8)
            aesKey = hkdfSha256(sharedSecret, salt, info, 32)
            val aad = buildAad(method, pathname, nowMs, hubKeyId)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            val ctWithTag = cipher.doFinal(plaintextBytes)
            val ctLen = ctWithTag.size - GCM_TAG_BYTES
            val ct = ctWithTag.copyOfRange(0, ctLen)
            val tag = ctWithTag.copyOfRange(ctLen, ctWithTag.size)

            return buildString(256) {
                append("{\"v\":\"")
                append(PROTOCOL)
                append("\",\"kid\":\"")
                append(hubKeyId)
                append("\",\"epk\":\"")
                append(encodeBase64Url(epkRaw))
                append("\",\"salt\":\"")
                append(encodeBase64Url(salt))
                append("\",\"iv\":\"")
                append(encodeBase64Url(iv))
                append("\",\"ts\":")
                append(nowMs)
                append(",\"ct\":\"")
                append(encodeBase64Url(ct))
                append("\",\"tag\":\"")
                append(encodeBase64Url(tag))
                append("\"}")
            }
        } finally {
            sharedSecret.fill(0)
            aesKey?.fill(0)
            plaintextBytes.fill(0)
        }
    }
}
