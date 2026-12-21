package dev.opentiara.companion

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class TiaraE2eCryptoTest {

    @Test
    fun toUnsigned32BytesHandlesLeadingZeroAndShortValues() {
        val thirtyThree = ByteArray(33).apply { this[1] = 0x80.toByte(); this[32] = 0x7F }
        val normalized = TiaraE2eCrypto.toUnsigned32Bytes(BigInteger(thirtyThree))
        assertEquals(32, normalized.size)
        assertEquals(0x80.toByte(), normalized[0])
        assertEquals(0x7F.toByte(), normalized[31])

        val small = TiaraE2eCrypto.toUnsigned32Bytes(BigInteger.valueOf(42))
        assertEquals(32, small.size)
        assertEquals(0.toByte(), small[0])
        assertEquals(42.toByte(), small[31])
    }

    @Test
    fun hkdfSha256MatchesRfc5869Vector1() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = byteArrayOf(
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c,
        )
        val info = byteArrayOf(
            0xf0.toByte(), 0xf1.toByte(), 0xf2.toByte(), 0xf3.toByte(), 0xf4.toByte(),
            0xf5.toByte(), 0xf6.toByte(), 0xf7.toByte(), 0xf8.toByte(), 0xf9.toByte(),
        )
        val okm = TiaraE2eCrypto.hkdfSha256(ikm, salt, info, 42)
        val expectedHex =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        val actualHex = okm.joinToString("") { "%02x".format(it) }
        assertEquals(expectedHex, actualHex)
    }

    @Test
    fun encryptEnvelopeRoundTripsAndHidesCanaryOtpOnWire() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val hubKp = kpg.generateKeyPair()
        val hubPubRaw = TiaraE2eCrypto.encodeUncompressedPoint(hubKp.public as ECPublicKey)
        val hubKeyId = TiaraE2eCrypto.computeKeyId(hubPubRaw)
        val hubPubB64 = TiaraE2eCrypto.encodeBase64Url(hubPubRaw)

        val canaryOtp = "492817"
        val payloadJson = """{"origin":"https://bank.example.com","message":"Code $canaryOtp"}"""
        val nowMs = 1766330000000L

        val envelopeJson = TiaraE2eCrypto.encryptEnvelope(
            hubPubBase64Url = hubPubB64,
            hubKeyId = hubKeyId,
            method = "POST",
            pathname = "/api/otp/webhook",
            payloadJson = payloadJson,
            nowMs = nowMs,
        )

        // Plaintext OTP MUST NOT appear anywhere in wire envelope
        assertFalse(envelopeJson.contains(canaryOtp))
        assertTrue(envelopeJson.contains("\"v\":\"tiara-e2e-v1\""))

        // Parse and decrypt using Hub private key to prove full round-trip
        fun extractStr(field: String): String =
            Regex(""""$field":"([^"]+)"""").find(envelopeJson)!!.groupValues[1]

        val epkRaw = TiaraE2eCrypto.decodeBase64Url(extractStr("epk"))
        val salt = TiaraE2eCrypto.decodeBase64Url(extractStr("salt"))
        val iv = TiaraE2eCrypto.decodeBase64Url(extractStr("iv"))
        val ct = TiaraE2eCrypto.decodeBase64Url(extractStr("ct"))
        val tag = TiaraE2eCrypto.decodeBase64Url(extractStr("tag"))

        val peerPub = TiaraE2eCrypto.decodeUncompressedPoint(epkRaw)
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(hubKp.private)
        ka.doPhase(peerPub, true)
        val ss = ka.generateSecret()
        val aesKey = TiaraE2eCrypto.hkdfSha256(ss, salt, "tiara-e2e-v1:aes-256-gcm:$hubKeyId".toByteArray(), 32)

        val combined = ByteArray(ct.size + tag.size)
        System.arraycopy(ct, 0, combined, 0, ct.size)
        System.arraycopy(tag, 0, combined, ct.size, tag.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(TiaraE2eCrypto.buildAad("POST", "/api/otp/webhook", nowMs, hubKeyId))
        val decrypted = String(cipher.doFinal(combined), Charsets.UTF_8)
        assertEquals(payloadJson, decrypted)

        // Also verify uncompressed point round-trip
        assertArrayEquals(hubPubRaw, TiaraE2eCrypto.encodeUncompressedPoint(TiaraE2eCrypto.decodeUncompressedPoint(hubPubRaw)))
    }
}
