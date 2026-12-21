package dev.opentiara.companion

import android.content.Context

data class CompanionConfig(
    val hubUrl: String,
    val pairToken: String,
    val allowedOrigin: String,
    val relayEnabled: Boolean,
)

/**
 * Private on-device pairing configuration store.
 * Never logs pair tokens or forwards SMS unless relayEnabled == true.
 */
class OtpConfigStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): CompanionConfig {
        return CompanionConfig(
            hubUrl = prefs.getString(KEY_HUB_URL, "http://127.0.0.1:7742") ?: "http://127.0.0.1:7742",
            pairToken = prefs.getString(KEY_PAIR_TOKEN, "") ?: "",
            allowedOrigin = prefs.getString(KEY_ALLOWED_ORIGIN, "http://127.0.0.1:7743") ?: "",
            relayEnabled = prefs.getBoolean(KEY_RELAY_ENABLED, false),
        )
    }

    fun save(config: CompanionConfig) {
        val validatedHub = OtpExtractor.validateHubUrl(config.hubUrl)
        prefs.edit()
            .putString(KEY_HUB_URL, validatedHub)
            .putString(KEY_PAIR_TOKEN, config.pairToken.trim())
            .putString(KEY_ALLOWED_ORIGIN, config.allowedOrigin.trim())
            .putBoolean(KEY_RELAY_ENABLED, config.relayEnabled)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "opentiara_companion_prefs"
        private const val KEY_HUB_URL = "hub_url"
        private const val KEY_PAIR_TOKEN = "pair_token"
        private const val KEY_ALLOWED_ORIGIN = "allowed_origin"
        private const val KEY_RELAY_ENABLED = "relay_enabled"
    }
}
