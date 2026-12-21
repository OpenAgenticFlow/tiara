package dev.opentiara.companion

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

data class DeliveryResult(
    val ok: Boolean,
    val statusCode: Int,
    val masked: String? = null,
    val errorCode: String? = null,
)

/**
 * Zero-dependency HTTPS/loopback client for POST /api/otp/webhook.
 * Strictly returns redacted receipts and never logs plaintext SMS or OTPs.
 */
object BlindOtpClient {
    fun deliver(
        hubUrl: String,
        pairToken: String,
        origin: String,
        message: String,
        source: String = "android_companion_sms",
    ): DeliveryResult {
        val safeHub = OtpExtractor.validateHubUrl(hubUrl)
        if (pairToken.isBlank()) {
            return DeliveryResult(ok = false, statusCode = 0, errorCode = "MISSING_PAIR_TOKEN")
        }

        val url = URL("$safeHub/api/otp/webhook")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 5000
            readTimeout = 5000
            doOutput = true
            setRequestProperty("Authorization", "Bearer $pairToken")
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
        }

        return try {
            val body = JSONObject()
                .put("origin", origin)
                .put("message", message)
                .put("source", source)
                .toString()

            conn.outputStream.use { os ->
                os.write(body.toByteArray(Charsets.UTF_8))
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.use { s ->
                BufferedReader(InputStreamReader(s, Charsets.UTF_8)).readText()
            } ?: "{}"

            val json = try {
                JSONObject(text)
            } catch (_: Exception) {
                JSONObject()
            }

            if (code in 200..299) {
                DeliveryResult(
                    ok = true,
                    statusCode = code,
                    masked = json.optString("masked", "••••••"),
                )
            } else {
                DeliveryResult(
                    ok = false,
                    statusCode = code,
                    errorCode = json.optString("code", "HTTP_$code"),
                )
            }
        } catch (_: Exception) {
            DeliveryResult(ok = false, statusCode = 0, errorCode = "NETWORK_ERROR")
        } finally {
            conn.disconnect()
        }
    }
}
