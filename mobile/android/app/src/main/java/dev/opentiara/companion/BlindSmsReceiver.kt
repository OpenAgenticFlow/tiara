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
            val effectiveOriginFilter = overrideOrigin?.takeIf { it.isNotBlank() } ?: config.allowedOrigin

            // Ensure extracted code and raw SMS body are never logged in plaintext
            val maskedPreview = "•".repeat(extracted.length)
            val pending = receiver.goAsync()
            executor.execute {
                try {
                    val activeChallenges = BlindOtpClient.fetchActiveChallenges(
                        hubUrl = config.hubUrl,
                        pairToken = config.pairToken,
                    )
                    if (activeChallenges.isEmpty()) {
                        Log.i(TAG, "Blind SMS skipped: no active AWAITING_OTP challenge on Hub")
                        return@execute
                    }
                    val matched = OtpExtractor.matchActiveChallenge(
                        rawMessage = rawBody,
                        challenges = activeChallenges,
                        originFilterCsv = effectiveOriginFilter,
                    )
                    if (matched == null) {
                        Log.i(TAG, "Blind SMS skipped: message did not uniquely match active Hub challenge")
                        return@execute
                    }
                    // Strip all personal SMS PII before leaving the phone; relay strictly the code.
                    val sanitizedPayload = "Verification code: $extracted"
                    val result = BlindOtpClient.deliver(
                        hubUrl = config.hubUrl,
                        pairToken = config.pairToken,
                        origin = matched.allowedOrigin,
                        message = sanitizedPayload,
                        source = source,
                        runId = matched.runId,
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
