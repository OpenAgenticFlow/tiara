package dev.opentiara.companion

import android.app.Notification
import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import java.util.concurrent.Executors

/**
 * NotificationListenerService Blind-OTP relay.
 * Extracts OTPs strictly in RAM and relays them to the paired OpenTiara Hub
 * with zero plaintext OTP logging or disk persistence.
 */
class BlindNotificationListenerService : NotificationListenerService() {

    override fun onListenerConnected() {
        super.onListenerConnected()
        isConnected = true
    }

    override fun onListenerDisconnected() {
        isConnected = false
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null || sbn.packageName == packageName) return

        val extras = sbn.notification?.extras ?: return
        val parts = linkedSetOf<String>()
        listOf(
            Notification.EXTRA_TITLE,
            Notification.EXTRA_TEXT,
            Notification.EXTRA_BIG_TEXT,
            Notification.EXTRA_SUB_TEXT,
        ).forEach { key ->
            extras.getCharSequence(key)?.toString()?.trim()?.takeIf { it.isNotEmpty() }?.let {
                parts.add(it)
            }
        }
        extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { line ->
            line?.toString()?.trim()?.takeIf { it.isNotEmpty() }?.let { parts.add(it) }
        }
        if (parts.isEmpty()) return

        val combined = parts.joinToString(" ")
        val config = OtpConfigStore(applicationContext).load()
        if (!config.relayEnabled || config.pairToken.isBlank()) {
            return
        }

        val extracted = OtpExtractor.extract(combined) ?: return
        val maskedPreview = "•".repeat(extracted.length)

        executor.execute {
            val activeChallenges = BlindOtpClient.fetchActiveChallenges(
                hubUrl = config.hubUrl,
                pairToken = config.pairToken,
            )
            if (activeChallenges.isEmpty()) {
                Log.i(TAG, "Blind Notification skipped: no active AWAITING_OTP challenge on Hub")
                return@execute
            }
            val matched = OtpExtractor.matchActiveChallenge(
                rawMessage = combined,
                challenges = activeChallenges,
                originFilterCsv = config.allowedOrigin,
            )
            if (matched == null) {
                Log.i(TAG, "Blind Notification skipped: did not uniquely match active Hub challenge")
                return@execute
            }
            // Strip personal notification PII before leaving the phone; relay strictly the code.
            val sanitizedPayload = "Verification code: $extracted"
            val result = BlindOtpClient.deliver(
                hubUrl = config.hubUrl,
                pairToken = config.pairToken,
                origin = matched.allowedOrigin,
                message = sanitizedPayload,
                source = "android_notification_listener",
                runId = matched.runId,
            )
            if (result.ok) {
                Log.i(TAG, "Blind Notification OTP relayed (${result.masked ?: maskedPreview}) HTTP ${result.statusCode}")
            } else {
                Log.w(TAG, "Blind Notification OTP relay rejected (${result.errorCode ?: "ERR"}) HTTP ${result.statusCode}")
            }
        }
    }

    companion object {
        private const val TAG = "OpenTiaraOtp"
        private val executor = Executors.newSingleThreadExecutor()

        @Volatile
        var isConnected: Boolean = false
            internal set

        fun isPermissionGranted(context: Context): Boolean {
            val enabledListeners = Settings.Secure.getString(
                context.contentResolver,
                "enabled_notification_listeners",
            ) ?: return false
            val component = ComponentName(context, BlindNotificationListenerService::class.java)
            val fullName = component.flattenToString()
            val shortName = component.flattenToShortString()
            return enabledListeners.split(":").any { entry ->
                val trimmed = entry.trim()
                trimmed.equals(fullName, ignoreCase = true) ||
                    trimmed.equals(shortName, ignoreCase = true)
            }
        }
    }
}
