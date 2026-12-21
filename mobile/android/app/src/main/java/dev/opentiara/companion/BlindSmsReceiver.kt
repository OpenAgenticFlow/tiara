package dev.opentiara.companion

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.util.Log
import java.util.concurrent.Executors

/**
 * Scoped RECEIVE_SMS receiver for Android 13-16.
 * Bypasses Android 15/16 NotificationListenerService sensitive-OTP redaction while
 * keeping raw SMS bodies and extracted codes strictly ephemeral (zero disk/logcat retention).
 */
class BlindSmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return
        val body = messages.joinToString("") { it.messageBody ?: "" }
        relayIfEligible(context, body, overrideOrigin = null, source = "android_companion_sms")
    }

    companion object {
        private const val TAG = "OpenTiaraOtp"
        private val executor = Executors.newSingleThreadExecutor()

        internal fun relayIfEligible(
            receiver: BroadcastReceiver,
            context: Context,
            rawBody: String,
            overrideOrigin: String?,
            source: String,
        ) {
            val config = OtpConfigStore(context).load()
            if (!config.relayEnabled || config.pairToken.isBlank()) return

            val extracted = OtpExtractor.extract(rawBody) ?: return
            val targetOrigin = overrideOrigin?.takeIf { it.isNotBlank() } ?: config.allowedOrigin
            if (targetOrigin.isBlank()) return

            // Ensure extracted length is never logged in plaintext
            val maskedPreview = "•".repeat(extracted.length)
            val pending = receiver.goAsync()
            executor.execute {
                try {
                    val result = BlindOtpClient.deliver(
                        hubUrl = config.hubUrl,
                        pairToken = config.pairToken,
                        origin = targetOrigin,
                        message = rawBody,
                        source = source,
                    )
                    if (result.ok) {
                        Log.i(TAG, "Blind OTP relayed (${result.masked ?: maskedPreview}) HTTP ${result.statusCode}")
                    } else {
                        Log.w(TAG, "Blind OTP relay rejected (${result.errorCode ?: "ERR"}) HTTP ${result.statusCode}")
                    }
                } finally {
                    pending.finish()
                }
            }
        }
    }

    private fun relayIfEligible(
        context: Context,
        rawBody: String,
        overrideOrigin: String?,
        source: String,
    ) {
        Companion.relayIfEligible(this, context, rawBody, overrideOrigin, source)
    }
}
