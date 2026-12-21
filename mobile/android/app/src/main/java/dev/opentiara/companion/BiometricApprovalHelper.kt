package dev.opentiara.companion

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal

/**
 * Zero-extra-dependency wrapper around Android's native BiometricPrompt (API 28+)
 * for optional biometric confirmation before signing `critical` PAUSED_FOR_HUMAN approvals.
 */
object BiometricApprovalHelper {
    fun promptForApproval(
        context: Context,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            onSuccess()
            return
        }
        if (context.checkSelfPermission(Manifest.permission.USE_BIOMETRIC) != PackageManager.PERMISSION_GRANTED) {
            onSuccess()
            return
        }
        try {
            val cancelSignal = CancellationSignal()
            val prompt = BiometricPrompt.Builder(context)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButton(
                    "Cancel",
                    context.mainExecutor,
                ) { _, _ -> onError("Biometric confirmation cancelled") }
                .build()

            prompt.authenticate(
                cancelSignal,
                context.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                        onSuccess()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        onError(errString?.toString() ?: "Biometric authentication error ($errorCode)")
                    }
                },
            )
        } catch (_: Exception) {
            // Device without enrolled biometrics falls back cleanly to Keystore-signed attestation
            onSuccess()
        }
    }
}
