package dev.opentiara.companion

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Debug-only E2E test receiver gated strictly by BuildConfig.DEBUG so release APKs
 * never accept synthetic test SMS broadcasts.
 */
class DebugTestSmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!BuildConfig.DEBUG) return
        if (intent.action != ACTION_TEST_SMS) return
        val message = intent.getStringExtra("message") ?: return
        val origin = intent.getStringExtra("origin")
        BlindSmsReceiver.relayIfEligible(
            receiver = this,
            context = context,
            rawBody = message,
            overrideOrigin = origin,
            source = "android_companion_debug_sms",
        )
    }

    companion object {
        const val ACTION_TEST_SMS = "dev.opentiara.companion.ACTION_TEST_SMS"
    }
}
