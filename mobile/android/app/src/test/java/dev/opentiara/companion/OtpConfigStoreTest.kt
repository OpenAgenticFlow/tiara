package dev.opentiara.companion

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class OtpConfigStoreTest {

    private class JcaAesGcmSecretCipher(
        private val secretKey: SecretKey = generateAes256Key(),
    ) : SecretCipher {
        private val rng = SecureRandom()

        override fun encrypt(plaintext: String): String {
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
            return "v1:" + Base64.getEncoder().encodeToString(combined)
        }

        override fun decrypt(encoded: String): String {
            if (!encoded.startsWith("v1:")) {
                throw GeneralSecurityException("Bad prefix")
            }
            val payload = Base64.getDecoder().decode(encoded.removePrefix("v1:"))
            if (payload.size <= 12) {
                throw GeneralSecurityException("Truncated payload")
            }
            val iv = payload.copyOfRange(0, 12)
            val ciphertext = payload.copyOfRange(12, payload.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }

        companion object {
            fun generateAes256Key(): SecretKey {
                val gen = KeyGenerator.getInstance("AES")
                gen.init(256)
                return gen.generateKey()
            }
        }
    }

    private class InMemorySharedPreferences : SharedPreferences {
        private val map = linkedMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? =
            (map[key] as? String) ?: defValue

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (map[key] as? MutableSet<String>) ?: defValues

        override fun getInt(key: String?, defValue: Int): Int = (map[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (map[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (map[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            (map[key] as? Boolean) ?: defValue

        override fun contains(key: String?): Boolean = map.containsKey(key)

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private val removals = linkedSetOf<String>()
            private var clearAll = false

            override fun putString(key: String?, value: String?) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = value
                }
            }

            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = values
                }
            }

            override fun putInt(key: String?, value: Int) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = value
                }
            }

            override fun putLong(key: String?, value: Long) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = value
                }
            }

            override fun putFloat(key: String?, value: Float) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = value
                }
            }

            override fun putBoolean(key: String?, value: Boolean) = apply {
                if (key != null) {
                    removals.remove(key)
                    pending[key] = value
                }
            }

            override fun remove(key: String?) = apply {
                if (key != null) {
                    pending.remove(key)
                    removals.add(key)
                }
            }

            override fun clear() = apply {
                clearAll = true
                pending.clear()
                removals.clear()
            }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                if (clearAll) map.clear()
                for (k in removals) map.remove(k)
                for ((k, v) in pending) {
                    if (v == null) map.remove(k) else map[k] = v
                }
            }
        }

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
    }

    @Test
    fun encryptsPairTokenWithUniqueIvsAndRoundTripsCleanly() {
        val prefs = InMemorySharedPreferences()
        val store = OtpConfigStore(prefs, JcaAesGcmSecretCipher())
        val rawToken = "tiara_secret_pair_token_12345"

        store.save(
            CompanionConfig(
                hubUrl = "https://hub.example.ts.net/",
                pairToken = "  $rawToken  ",
                allowedOrigin = "https://login.example.com",
                relayEnabled = true,
            ),
        )

        assertNull(prefs.getString(OtpConfigStore.KEY_LEGACY_PAIR_TOKEN, null))
        val firstEnc = prefs.getString(OtpConfigStore.KEY_ENC_PAIR_TOKEN, null)
        assertNotNull(firstEnc)
        assertTrue(firstEnc!!.startsWith("v1:"))
        assertNotEquals(rawToken, firstEnc)
        assertTrue(!firstEnc.contains(rawToken))

        // Saving the same token again must use a fresh random IV
        store.save(
            CompanionConfig(
                hubUrl = "https://hub.example.ts.net",
                pairToken = rawToken,
                allowedOrigin = "https://login.example.com",
                relayEnabled = true,
            ),
        )
        val secondEnc = prefs.getString(OtpConfigStore.KEY_ENC_PAIR_TOKEN, null)
        assertNotNull(secondEnc)
        assertNotEquals(firstEnc, secondEnc)

        val loaded = store.load()
        assertEquals("https://hub.example.ts.net", loaded.hubUrl)
        assertEquals(rawToken, loaded.pairToken)
        assertEquals("https://login.example.com", loaded.allowedOrigin)
        assertEquals(true, loaded.relayEnabled)
        assertNull(loaded.keyError)
    }

    @Test
    fun migratesLegacyPlaintextPairTokenAndScrubsPlaintextKey() {
        val prefs = InMemorySharedPreferences()
        val legacyToken = "legacy_plain_token_9876"
        prefs.edit()
            .putString(OtpConfigStore.KEY_HUB_URL, "http://127.0.0.1:7742")
            .putString(OtpConfigStore.KEY_LEGACY_PAIR_TOKEN, legacyToken)
            .putBoolean(OtpConfigStore.KEY_RELAY_ENABLED, true)
            .apply()

        val store = OtpConfigStore(prefs, JcaAesGcmSecretCipher())
        val loaded = store.load()

        assertEquals(legacyToken, loaded.pairToken)
        assertNull(loaded.keyError)
        assertEquals(false, prefs.contains(OtpConfigStore.KEY_LEGACY_PAIR_TOKEN))
        val migratedEnc = prefs.getString(OtpConfigStore.KEY_ENC_PAIR_TOKEN, null)
        assertNotNull(migratedEnc)
        assertTrue(migratedEnc!!.startsWith("v1:"))
        assertTrue(!migratedEnc.contains(legacyToken))
    }

    @Test
    fun recoversSafelyFromCorruptedCiphertextOrInvalidatedKey() {
        val prefs = InMemorySharedPreferences()
        val writerStore = OtpConfigStore(prefs, JcaAesGcmSecretCipher())
        writerStore.save(
            CompanionConfig(
                hubUrl = "https://hub.example.ts.net",
                pairToken = "secret_token_abc",
                allowedOrigin = "https://bank.example.com",
                relayEnabled = true,
            ),
        )

        // Simulate key invalidation / AEADBadTagException using a different AES key
        val wrongKeyStore = OtpConfigStore(prefs, JcaAesGcmSecretCipher())
        val recovered = wrongKeyStore.load()

        assertEquals("", recovered.pairToken)
        assertNotNull(recovered.keyError)
        assertEquals(false, prefs.contains(OtpConfigStore.KEY_ENC_PAIR_TOKEN))

        // Also verify malformed ciphertext string recovery
        prefs.edit().putString(OtpConfigStore.KEY_ENC_PAIR_TOKEN, "v1:not-valid-cipher").apply()
        val recoveredMalformed = wrongKeyStore.load()
        assertEquals("", recoveredMalformed.pairToken)
        assertNotNull(recoveredMalformed.keyError)
        assertEquals(false, prefs.contains(OtpConfigStore.KEY_ENC_PAIR_TOKEN))
    }
}
