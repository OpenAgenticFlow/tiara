package dev.opentiara.companion

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.SSLException

data class ActiveOtpChallenge(
    val runId: String,
    val allowedOrigin: String,
    val serviceHint: String = "",
    val expiresAt: Long = 0L,
)

data class SessionExchangeResult(
    val ok: Boolean,
    val statusCode: Int,
    val setCookie: String? = null,
    val errorCode: String? = null,
)

data class DeliveryResult(
    val ok: Boolean,
    val statusCode: Int,
    val masked: String? = null,
    val errorCode: String? = null,
)

data class HubStatusResult(
    val connected: Boolean,
    val statusCode: Int,
    val waitingCount: Int = 0,
    val pendingSummary: String? = null,
    val errorCode: String? = null,
)

/**
 * Zero-dependency HTTPS/loopback client for OpenTiara Hub APIs
 * (/api/otp/webhook and /api/status).
 * Strictly returns redacted receipts and never logs plaintext SMS, notifications, or OTPs.
 */
object BlindOtpClient {
    fun fetchActiveChallenges(hubUrl: String, pairToken: String): List<ActiveOtpChallenge> {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: Exception) {
            return emptyList()
        }
        if (pairToken.isBlank()) return emptyList()

        var conn: HttpURLConnection? = null
        return try {
            val url = URL("$safeHub/api/otp/challenges")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 3000
                readTimeout = 3000
                setRequestProperty("Authorization", "Bearer $pairToken")
            }
            if (conn.responseCode !in 200..299) return emptyList()
            val text = conn.inputStream?.use { s ->
                BufferedReader(InputStreamReader(s, Charsets.UTF_8)).readText()
            } ?: "{}"
            val json = JSONObject(text)
            val arr = json.optJSONArray("challenges") ?: return emptyList()
            val out = mutableListOf<ActiveOtpChallenge>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val runId = obj.optString("runId", "").trim()
                val allowedOrigin = obj.optString("allowedOrigin", "").trim()
                if (runId.isNotEmpty() && allowedOrigin.isNotEmpty()) {
                    out.add(
                        ActiveOtpChallenge(
                            runId = runId,
                            allowedOrigin = allowedOrigin,
                            serviceHint = obj.optString("serviceHint", "").trim(),
                            expiresAt = obj.optLong("expiresAt", 0L),
                        ),
                    )
                }
            }
            out
        } catch (_: Exception) {
            emptyList()
        } finally {
            conn?.disconnect()
        }
    }

    fun exchangeSessionCookie(hubUrl: String, pairToken: String): SessionExchangeResult {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: SecurityException) {
            return SessionExchangeResult(ok = false, statusCode = 0, errorCode = "INSECURE_HUB_URL")
        } catch (_: IllegalArgumentException) {
            return SessionExchangeResult(ok = false, statusCode = 0, errorCode = "INVALID_HUB_URL")
        }
        if (pairToken.isBlank()) {
            return SessionExchangeResult(ok = false, statusCode = 0, errorCode = "MISSING_PAIR_TOKEN")
        }

        var conn: HttpURLConnection? = null
        return try {
            val url = URL("$safeHub/auth/pair")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
            val body = JSONObject().put("token", pairToken).toString()
            conn.outputStream.use { os ->
                os.write(body.toByteArray(Charsets.UTF_8))
            }
            val code = conn.responseCode
            val cookieHeader = conn.headerFields
                ?.entries
                ?.firstOrNull { it.key != null && it.key.equals("Set-Cookie", ignoreCase = true) }
                ?.value
                ?.firstOrNull { it.contains("tiara_session=") }
            if (code in 200..299 && !cookieHeader.isNullOrBlank()) {
                SessionExchangeResult(ok = true, statusCode = code, setCookie = cookieHeader)
            } else {
                val mappedError = when (code) {
                    401, 403 -> "UNAUTHORIZED"
                    429 -> "RATE_LIMITED"
                    else -> "HTTP_$code"
                }
                SessionExchangeResult(ok = false, statusCode = code, errorCode = mappedError)
            }
        } catch (_: SSLException) {
            SessionExchangeResult(ok = false, statusCode = 0, errorCode = "TLS_ERROR")
        } catch (_: Exception) {
            SessionExchangeResult(ok = false, statusCode = 0, errorCode = "NETWORK_ERROR")
        } finally {
            conn?.disconnect()
        }
    }

    fun deliver(
        hubUrl: String,
        pairToken: String,
        origin: String,
        message: String,
        source: String = "android_companion_sms",
        runId: String? = null,
    ): DeliveryResult {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: SecurityException) {
            return DeliveryResult(ok = false, statusCode = 0, errorCode = "INSECURE_HUB_URL")
        } catch (_: IllegalArgumentException) {
            return DeliveryResult(ok = false, statusCode = 0, errorCode = "INVALID_HUB_URL")
        }

        if (pairToken.isBlank()) {
            return DeliveryResult(ok = false, statusCode = 0, errorCode = "MISSING_PAIR_TOKEN")
        }

        var conn: HttpURLConnection? = null
        return try {
            val url = URL("$safeHub/api/otp/webhook")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
                doOutput = true
                setRequestProperty("Authorization", "Bearer $pairToken")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }

            val bodyObj = JSONObject()
                .put("origin", origin)
                .put("message", message)
                .put("source", source)
            if (!runId.isNullOrBlank()) {
                bodyObj.put("runId", runId)
            }
            val body = bodyObj.toString()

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
        } catch (_: SSLException) {
            DeliveryResult(ok = false, statusCode = 0, errorCode = "TLS_ERROR")
        } catch (_: Exception) {
            DeliveryResult(ok = false, statusCode = 0, errorCode = "NETWORK_ERROR")
        } finally {
            conn?.disconnect()
        }
    }

    fun checkHealth(hubUrl: String, pairToken: String): HubStatusResult {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: SecurityException) {
            return HubStatusResult(connected = false, statusCode = 0, errorCode = "INSECURE_HUB_URL")
        } catch (_: IllegalArgumentException) {
            return HubStatusResult(connected = false, statusCode = 0, errorCode = "INVALID_HUB_URL")
        }

        if (pairToken.isBlank()) {
            return HubStatusResult(connected = false, statusCode = 0, errorCode = "MISSING_PAIR_TOKEN")
        }

        var conn: HttpURLConnection? = null
        return try {
            val url = URL("$safeHub/api/status")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("Authorization", "Bearer $pairToken")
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
                val (waitingCount, summary) = summarizeWaitingHandoffs(json.optJSONArray("handoffs"))
                HubStatusResult(
                    connected = true,
                    statusCode = code,
                    waitingCount = waitingCount,
                    pendingSummary = summary,
                )
            } else {
                val mappedError = when (code) {
                    401, 403 -> "UNAUTHORIZED"
                    429 -> "RATE_LIMITED"
                    else -> json.optString("code", "HTTP_$code").ifBlank { "HTTP_$code" }
                }
                HubStatusResult(
                    connected = false,
                    statusCode = code,
                    errorCode = mappedError,
                )
            }
        } catch (_: SSLException) {
            HubStatusResult(connected = false, statusCode = 0, errorCode = "TLS_ERROR")
        } catch (_: Exception) {
            HubStatusResult(connected = false, statusCode = 0, errorCode = "NETWORK_ERROR")
        } finally {
            conn?.disconnect()
        }
    }

    private fun summarizeWaitingHandoffs(handoffs: JSONArray?): Pair<Int, String?> {
        if (handoffs == null || handoffs.length() == 0) return 0 to null
        var approvals = 0
        var takeovers = 0
        var otps = 0
        for (i in 0 until handoffs.length()) {
            val item = handoffs.optJSONObject(i) ?: continue
            when (item.optString("status")) {
                "PAUSED_FOR_HUMAN" -> approvals += 1
                "LIVE_TAKEOVER" -> takeovers += 1
                "AWAITING_OTP" -> otps += 1
            }
        }
        val total = approvals + takeovers + otps
        if (total == 0) return 0 to null
        val parts = mutableListOf<String>()
        if (approvals > 0) parts.add("$approvals approval${if (approvals > 1) "s" else ""}")
        if (takeovers > 0) parts.add("$takeovers takeover${if (takeovers > 1) "s" else ""}")
        if (otps > 0) parts.add("$otps OTP")
        return total to parts.joinToString(", ")
    }
}
