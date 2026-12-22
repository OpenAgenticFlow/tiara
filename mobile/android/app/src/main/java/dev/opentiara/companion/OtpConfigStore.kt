package dev.opentiara.companion

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class CompanionConfig(
    val hubUrl: String,
    val pairToken: String,
    val allowedOrigin: String,
    val relayEnabled: Boolean,
    val keyError: String? = null,
    val biometricCritical: Boolean = false,
)

interface SecretCipher {
    fun encrypt(plaintext: String): String
    fun decrypt(encoded: String): String
}

/**
 * Android Keystore-backed AES-256-GCM cipher.
 * Encodes ciphertext as "v1:" + Base64(12-byte IV || ciphertext+GCM tag) using java.util.Base64.
 */
class AndroidKeyStoreCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : SecretCipher {

    override fun encrypt(plaintext: String): String {
        val secretKey = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        if (iv == null || iv.size != GCM_IV_LENGTH_BYTES) {
            throw GeneralSecurityException("Unexpected GCM IV length from AndroidKeyStore")
        }
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
        return VERSION_PREFIX + Base64.getEncoder().encodeToString(combined)
    }

    override fun decrypt(encoded: String): String {
        if (!encoded.startsWith(VERSION_PREFIX)) {
            throw GeneralSecurityException("Unsupported ciphertext version prefix")
        }
        val payload = Base64.getDecoder().decode(encoded.removePrefix(VERSION_PREFIX))
        if (payload.size <= GCM_IV_LENGTH_BYTES) {
            throw GeneralSecurityException("Truncated ciphertext payload")
        }
        val iv = payload.copyOfRange(0, GCM_IV_LENGTH_BYTES)
        val ciphertext = payload.copyOfRange(GCM_IV_LENGTH_BYTES, payload.size)
        val secretKey = getExistingKey()
            ?: throw GeneralSecurityException("AndroidKeyStore key missing; re-pairing required")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv))
        val plaintextBytes = cipher.doFinal(ciphertext)
        return String(plaintextBytes, Charsets.UTF_8)
    }

    private fun getExistingKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        return entry?.secretKey
    }

    private fun getOrCreateKey(): SecretKey {
        getExistingKey()?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_SIZE_BITS)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_KEY_ALIAS = "dev.opentiara.companion.config_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val VERSION_PREFIX = "v1:"
        private const val GCM_IV_LENGTH_BYTES = 12
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val AES_KEY_SIZE_BITS = 256
    }
}

/**
 * Encrypted on-device pairing configuration store.
 * Stores pairToken exclusively under encrypted key `enc_pair_token`, migrates and scrubs
 * any legacy plaintext `pair_token`, and recovers safely on Keystore corruption/invalidation.
 */
class OtpConfigStore(
    private val prefs: SharedPreferences,
    private val cipher: SecretCipher,
) {
    constructor(context: Context) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        cipher = AndroidKeyStoreCipher(),
    )

    fun load(): CompanionConfig {
        val hubUrl = prefs.getString(KEY_HUB_URL, DEFAULT_HUB_URL) ?: DEFAULT_HUB_URL
        val allowedOrigin = prefs.getString(KEY_ALLOWED_ORIGIN, DEFAULT_ALLOWED_ORIGIN) ?: ""
        val relayEnabled = prefs.getBoolean(KEY_RELAY_ENABLED, false)
        val biometricCritical = prefs.getBoolean(KEY_BIOMETRIC_CRITICAL, false)

        val encPairToken = prefs.getString(KEY_ENC_PAIR_TOKEN, null)
        val legacyPairToken = prefs.getString(KEY_LEGACY_PAIR_TOKEN, null)

        var resolvedToken = ""
        var keyError: String? = null

        if (!encPairToken.isNullOrBlank()) {
            try {
                resolvedToken = cipher.decrypt(encPairToken)
                if (legacyPairToken != null) {
                    prefs.edit().remove(KEY_LEGACY_PAIR_TOKEN).apply()
                }
            } catch (e: GeneralSecurityException) {
                prefs.edit()
                    .remove(KEY_ENC_PAIR_TOKEN)
                    .remove(KEY_LEGACY_PAIR_TOKEN)
                    .apply()
                keyError = "Stored pairing token could not be decrypted (${e.javaClass.simpleName}). Please re-pair your device."
            } catch (e: IllegalArgumentException) {
                prefs.edit()
                    .remove(KEY_ENC_PAIR_TOKEN)
                    .remove(KEY_LEGACY_PAIR_TOKEN)
                    .apply()
                keyError = "Stored pairing token was malformed and cleared. Please re-pair your device."
            }
        } else if (!legacyPairToken.isNullOrBlank()) {
            val trimmedLegacy = legacyPairToken.trim()
            try {
                val encrypted = cipher.encrypt(trimmedLegacy)
                prefs.edit()
                    .putString(KEY_ENC_PAIR_TOKEN, encrypted)
                    .remove(KEY_LEGACY_PAIR_TOKEN)
                    .apply()
                resolvedToken = trimmedLegacy
            } catch (e: GeneralSecurityException) {
                prefs.edit()
                    .remove(KEY_LEGACY_PAIR_TOKEN)
                    .apply()
                keyError = "Failed to migrate pairing token to Keystore (${e.javaClass.simpleName}). Please re-pair."
            }
        } else if (legacyPairToken != null) {
            prefs.edit().remove(KEY_LEGACY_PAIR_TOKEN).apply()
        }

        return CompanionConfig(
            hubUrl = hubUrl,
            pairToken = resolvedToken,
            allowedOrigin = allowedOrigin,
            relayEnabled = relayEnabled,
            keyError = keyError,
            biometricCritical = biometricCritical,
        )
    }

    fun save(config: CompanionConfig) {
        val validatedHub = OtpExtractor.validateHubUrl(config.hubUrl)
        val trimmedToken = config.pairToken.trim()
        val editor = prefs.edit()
            .putString(KEY_HUB_URL, validatedHub)
            .putString(KEY_ALLOWED_ORIGIN, config.allowedOrigin.trim())
            .putBoolean(KEY_RELAY_ENABLED, config.relayEnabled)
            .putBoolean(KEY_BIOMETRIC_CRITICAL, config.biometricCritical)
            .remove(KEY_LEGACY_PAIR_TOKEN)

        if (trimmedToken.isNotEmpty()) {
            editor.putString(KEY_ENC_PAIR_TOKEN, cipher.encrypt(trimmedToken))
        } else {
            editor.remove(KEY_ENC_PAIR_TOKEN)
        }
        editor.apply()
    }

    fun clearPairingToken() {
        prefs.edit()
            .remove(KEY_ENC_PAIR_TOKEN)
            .remove(KEY_LEGACY_PAIR_TOKEN)
            .apply()
    }

    companion object {
        const val PREFS_NAME = "opentiara_companion_prefs"
        const val KEY_HUB_URL = "hub_url"
        const val KEY_ENC_PAIR_TOKEN = "enc_pair_token"
        const val KEY_LEGACY_PAIR_TOKEN = "pair_token"
        const val KEY_ALLOWED_ORIGIN = "allowed_origin"
        const val KEY_RELAY_ENABLED = "relay_enabled"
        const val KEY_BIOMETRIC_CRITICAL = "biometric_critical"
        const val DEFAULT_HUB_URL = "http://127.0.0.1:7742"
        const val DEFAULT_ALLOWED_ORIGIN = ""
    }
}
