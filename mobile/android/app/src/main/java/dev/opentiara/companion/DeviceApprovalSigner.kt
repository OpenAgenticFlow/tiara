package dev.opentiara.companion

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

data class DeviceKeyMetadata(
    val keyId: String,
    val publicKeySpkiBase64Url: String,
    val hardwareBacked: Boolean,
    val algorithm: String = "ECDSA-P256-SHA256",
)

data class SignedApprovalProof(
    val keyId: String,
    val signatureBase64Url: String,
    val signedNonce: String,
    val hardwareBacked: Boolean,
)

interface ApprovalSigner {
    fun getOrCreatePublicKey(): DeviceKeyMetadata
    fun signApproval(
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String,
        approvalDigest: String = "",
    ): SignedApprovalProof
}

object ApprovalSigningPayload {
    const val PROTOCOL = "HHP-APPROVE-V1"
    const val ALGORITHM = "ECDSA-P256-SHA256"

    fun build(
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String,
        approvalDigest: String = "",
    ): ByteArray {
        val parts = mutableListOf(
            PROTOCOL,
            ticketId,
            origin,
            action,
            riskLevel.ifBlank { "high" },
            approvalNonce,
        )
        if (approvalDigest.isNotBlank()) {
            parts.add(approvalDigest)
        }
        return parts.joinToString("\n").toByteArray(Charsets.UTF_8)
    }

    fun computeKeyId(spkiDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        val sb = StringBuilder(16)
        for (i in 0 until 8) {
            sb.append(String.format("%02x", digest[i]))
        }
        return sb.toString()
    }
}

/**
 * Hardware-backed Android Keystore ECDSA P-256 approval signer.
 * Attempts StrongBox hardware security module first (API 28+), falling back cleanly
 * to TEE Keystore on devices without StrongBox.
 */
class AndroidKeyStoreApprovalSigner(
    private val keyAlias: String = DEFAULT_SIGNING_KEY_ALIAS,
) : ApprovalSigner {

    override fun getOrCreatePublicKey(): DeviceKeyMetadata {
        val entry = getOrCreateEntry()
        val spki = entry.certificate.publicKey.encoded
        val keyId = ApprovalSigningPayload.computeKeyId(spki)
        val spkiB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(spki)
        val hw = isHardwareBacked(entry.privateKey)
        return DeviceKeyMetadata(
            keyId = keyId,
            publicKeySpkiBase64Url = spkiB64,
            hardwareBacked = hw,
        )
    }

    override fun signApproval(
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String,
        approvalDigest: String,
    ): SignedApprovalProof {
        val entry = getOrCreateEntry()
        val spki = entry.certificate.publicKey.encoded
        val keyId = ApprovalSigningPayload.computeKeyId(spki)
        val payload = ApprovalSigningPayload.build(
            ticketId,
            origin,
            action,
            riskLevel,
            approvalNonce,
            approvalDigest,
        )
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(payload)
        val derBytes = sig.sign()
        return SignedApprovalProof(
            keyId = keyId,
            signatureBase64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(derBytes),
            signedNonce = approvalNonce,
            hardwareBacked = isHardwareBacked(entry.privateKey),
        )
    }

    private fun getOrCreateEntry(): KeyStore.PrivateKeyEntry {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getEntry(keyAlias, null) as? KeyStore.PrivateKeyEntry)?.let { return it }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        if (tryStrongBox) {
            try {
                kpg.initialize(buildSpec(strongBox = true))
                kpg.generateKeyPair()
                (ks.getEntry(keyAlias, null) as? KeyStore.PrivateKeyEntry)?.let { return it }
            } catch (_: Exception) {
                // StrongBox unavailable on this device; fall back to TEE Keystore
            }
        }
        kpg.initialize(buildSpec(strongBox = false))
        kpg.generateKeyPair()
        return ks.getEntry(keyAlias, null) as KeyStore.PrivateKeyEntry
    }

    private fun buildSpec(strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    private fun isHardwareBacked(privateKey: PrivateKey): Boolean = try {
        val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            @Suppress("DEPRECATION")
            info.isInsideSecureHardware
        }
    } catch (_: Exception) {
        false
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_SIGNING_KEY_ALIAS = "dev.opentiara.companion.approval_ecdsa_p256"
    }
}
