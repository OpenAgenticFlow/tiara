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

data class HandoffTicketItem(
    val id: String,
    val kind: String,
    val agent: String,
    val status: String,
    val origin: String,
    val action: String,
    val summary: String,
    val riskLevel: String,
    val masked: String? = null,
    val vaultRef: String? = null,
    val approvalNonce: String? = null,
    val hardwareSigned: Boolean = false,
    val actionsPerformed: Int = 0,
    val createdAt: String = "",
)

data class HubStatusResult(
    val connected: Boolean,
    val statusCode: Int,
    val waitingCount: Int = 0,
    val pendingSummary: String? = null,
    val errorCode: String? = null,
    val tickets: List<HandoffTicketItem> = emptyList(),
    val cdpConnected: Boolean = false,
    val cdpTabCount: Int = 0,
    val latencyMs: Long = 0L,
)

/**
 * Zero-dependency HTTPS/loopback client for OpenTiara Hub APIs
 * (/api/otp/webhook and /api/status).
 * Strictly returns redacted receipts and never logs plaintext SMS, notifications, or OTPs.
 */
object BlindOtpClient {
    private val hubKeyCache = java.util.concurrent.ConcurrentHashMap<String, HubE2ePublicKey>()

    fun cacheHubPublicKey(hubUrl: String, keyId: String, pubBase64Url: String) {
        if (keyId.isNotBlank() && pubBase64Url.isNotBlank()) {
            hubKeyCache[hubUrl] = HubE2ePublicKey(keyId = keyId, pubBase64Url = pubBase64Url)
        }
    }

    fun fetchHubPublicKey(hubUrl: String, pairToken: String, forceRefresh: Boolean = false): HubE2ePublicKey? {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: Exception) {
            return null
        }
        if (!forceRefresh) {
            hubKeyCache[safeHub]?.let { return it }
        }
        if (pairToken.isBlank()) return null

        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("$safeHub/api/crypto/pubkey").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 3000
                readTimeout = 3000
                setRequestProperty("Authorization", "Bearer $pairToken")
            }
            if (conn.responseCode !in 200..299) return null
            val text = conn.inputStream?.use { s ->
                BufferedReader(InputStreamReader(s, Charsets.UTF_8)).readText()
            } ?: "{}"
            val json = JSONObject(text)
            val keyId = json.optString("keyId", "").trim()
            val pub = json.optString("pub", "").trim()
            if (keyId.isNotEmpty() && pub.isNotEmpty()) {
                HubE2ePublicKey(keyId = keyId, pubBase64Url = pub).also {
                    hubKeyCache[safeHub] = it
                }
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    private fun prepareWirePayload(
        safeHub: String,
        pairToken: String,
        method: String,
        pathname: String,
        plainJson: String,
        forceKeyRefresh: Boolean = false,
    ): Pair<String, String> {
        val hubKey = fetchHubPublicKey(safeHub, pairToken, forceRefresh = forceKeyRefresh)
        if (hubKey != null) {
            try {
                val envelope = TiaraE2eCrypto.encryptEnvelope(
                    hubPubBase64Url = hubKey.pubBase64Url,
                    hubKeyId = hubKey.keyId,
                    method = method,
                    pathname = pathname,
                    payloadJson = plainJson,
                )
                return TiaraE2eCrypto.CONTENT_TYPE to envelope
            } catch (_: Exception) {
                // Fall through if key material is invalid
            }
        }
        return "application/json; charset=utf-8" to plainJson
    }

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

        val bodyObj = JSONObject()
            .put("origin", origin)
            .put("message", message)
            .put("source", source)
        if (!runId.isNullOrBlank()) {
            bodyObj.put("runId", runId)
        }
        val plainBody = bodyObj.toString()

        for (attempt in 0..1) {
            var conn: HttpURLConnection? = null
            try {
                val (contentType, wireBody) = prepareWirePayload(
                    safeHub = safeHub,
                    pairToken = pairToken,
                    method = "POST",
                    pathname = "/api/otp/webhook",
                    plainJson = plainBody,
                    forceKeyRefresh = attempt > 0,
                )
                val url = URL("$safeHub/api/otp/webhook")
                conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 5000
                    readTimeout = 5000
                    doOutput = true
                    setRequestProperty("Authorization", "Bearer $pairToken")
                    setRequestProperty("Content-Type", contentType)
                }

                conn.outputStream.use { os ->
                    os.write(wireBody.toByteArray(Charsets.UTF_8))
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

                if (code == 409 && json.optString("code") == "E2E_KEY_MISMATCH" && attempt == 0) {
                    hubKeyCache.remove(safeHub)
                    continue
                }

                return if (code in 200..299) {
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
                return DeliveryResult(ok = false, statusCode = 0, errorCode = "TLS_ERROR")
            } catch (_: Exception) {
                return DeliveryResult(ok = false, statusCode = 0, errorCode = "NETWORK_ERROR")
            } finally {
                conn?.disconnect()
            }
        }
        return DeliveryResult(ok = false, statusCode = 0, errorCode = "E2E_KEY_MISMATCH")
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
        val startMs = System.currentTimeMillis()
        return try {
            val url = URL("$safeHub/api/status")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("Authorization", "Bearer $pairToken")
            }

            val code = conn.responseCode
            val elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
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
                val e2eObj = json.optJSONObject("e2e")
                if (e2eObj != null) {
                    cacheHubPublicKey(
                        safeHub,
                        e2eObj.optString("keyId", ""),
                        e2eObj.optString("pub", ""),
                    )
                }
                val handoffsArr = json.optJSONArray("handoffs")
                val (waitingCount, summary) = summarizeWaitingHandoffs(handoffsArr)
                val parsedTickets = parseTickets(handoffsArr)
                val cdpObj = json.optJSONObject("cdp")
                val cdpConnected = cdpObj?.optBoolean("connected", false) ?: false
                val cdpTabs = cdpObj?.optJSONArray("tabs")?.length() ?: 0
                HubStatusResult(
                    connected = true,
                    statusCode = code,
                    waitingCount = waitingCount,
                    pendingSummary = summary,
                    tickets = parsedTickets,
                    cdpConnected = cdpConnected,
                    cdpTabCount = cdpTabs,
                    latencyMs = elapsedMs,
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

    private fun parseTickets(handoffs: JSONArray?): List<HandoffTicketItem> {
        if (handoffs == null || handoffs.length() == 0) return emptyList()
        val out = mutableListOf<HandoffTicketItem>()
        for (i in 0 until handoffs.length()) {
            val obj = handoffs.optJSONObject(i) ?: continue
            val id = obj.optString("id", "").trim()
            if (id.isEmpty()) continue
            out.add(
                HandoffTicketItem(
                    id = id,
                    kind = obj.optString("kind", ""),
                    agent = obj.optString("agent", "agent"),
                    status = obj.optString("status", ""),
                    origin = obj.optString("origin", ""),
                    action = obj.optString("action", ""),
                    summary = obj.optString("summary", ""),
                    riskLevel = obj.optString("riskLevel", "high"),
                    masked = obj.optString("masked", "").ifBlank { null },
                    vaultRef = obj.optString("vaultRef", "").ifBlank { null },
                    approvalNonce = obj.optString("approvalNonce", "").ifBlank { null },
                    hardwareSigned = obj.optJSONObject("approvalAttestation")?.optBoolean("verified", false) ?: false,
                    actionsPerformed = obj.optInt("actionsPerformed", 0),
                    createdAt = obj.optString("createdAt", ""),
                ),
            )
        }
        return out
    }

    fun registerDeviceKey(
        hubUrl: String,
        pairToken: String,
        metadata: DeviceKeyMetadata,
        deviceLabel: String = "OpenTiara Android Companion",
    ): Boolean = postAuthenticatedJson(
        hubUrl = hubUrl,
        pairToken = pairToken,
        path = "/api/devices/register",
        body = JSONObject()
            .put("publicKeySpki", metadata.publicKeySpkiBase64Url)
            .put("deviceLabel", deviceLabel)
            .put("hardwareBacked", metadata.hardwareBacked)
            .put("algorithm", metadata.algorithm),
    )

    fun approveTicket(
        hubUrl: String,
        pairToken: String,
        ticketId: String,
        note: String = "Approved from OpenTiara Companion",
        signedProof: SignedApprovalProof? = null,
    ): Boolean {
        val body = JSONObject().put("note", note)
        if (signedProof != null) {
            body.put("deviceKeyId", signedProof.keyId)
                .put("deviceSignature", signedProof.signatureBase64Url)
                .put("signedNonce", signedProof.signedNonce)
        }
        return postAuthenticatedJson(
            hubUrl = hubUrl,
            pairToken = pairToken,
            path = "/api/handoffs/${ticketId.trim()}/approve",
            body = body,
        )
    }

    fun rejectTicket(
        hubUrl: String,
        pairToken: String,
        ticketId: String,
        note: String = "Rejected from OpenTiara Companion",
    ): Boolean = postAuthenticatedJson(
        hubUrl = hubUrl,
        pairToken = pairToken,
        path = "/api/handoffs/${ticketId.trim()}/reject",
        body = JSONObject().put("note", note),
    )

    data class BinaryStreamFrame(
        val contentType: String,
        val bytes: ByteArray,
        val seq: Int,
        val fps: Int,
    )

    private fun readAsciiLine(input: java.io.InputStream): String? {
        val buf = java.io.ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (buf.size() == 0) null else buf.toString(Charsets.UTF_8.name()).trimEnd('\r')
            }
            if (b == '\n'.code) {
                return buf.toString(Charsets.UTF_8.name()).trimEnd('\r')
            }
            buf.write(b)
            if (buf.size() > 8192) {
                throw IllegalStateException("Multipart header line exceeded 8 KB limit")
            }
        }
    }

    /**
     * Parses `multipart/x-mixed-replace` binary frames from `GET /api/handoffs/:id/stream`.
     * Stops cleanly when `maxFrames` is reached, EOF occurs, or `onFrame` returns `false`.
     */
    fun parseMultipartFrames(
        input: java.io.InputStream,
        boundary: String = "tiaraframe",
        maxFrames: Int = Int.MAX_VALUE,
        onFrame: (BinaryStreamFrame) -> Boolean,
    ): Int {
        val marker = "--$boundary"
        var emitted = 0
        while (emitted < maxFrames) {
            var line = readAsciiLine(input) ?: break
            while (line.isBlank() || line != marker) {
                if (line == "$marker--") return emitted
                line = readAsciiLine(input) ?: return emitted
            }
            var contentType = "image/jpeg"
            var contentLength = -1
            var seq = emitted + 1
            var fps = 12
            while (true) {
                val headerLine = readAsciiLine(input) ?: return emitted
                if (headerLine.isEmpty()) break
                val colonIdx = headerLine.indexOf(':')
                if (colonIdx <= 0) continue
                val key = headerLine.substring(0, colonIdx).trim().lowercase()
                val value = headerLine.substring(colonIdx + 1).trim()
                when (key) {
                    "content-type" -> contentType = value
                    "content-length" -> contentLength = value.toIntOrNull() ?: -1
                    "x-tiara-frame-seq" -> seq = value.toIntOrNull() ?: seq
                    "x-tiara-fps" -> fps = value.toIntOrNull() ?: fps
                }
            }
            if (contentLength <= 0 || contentLength > 4 * 1024 * 1024) {
                return emitted
            }
            val payload = ByteArray(contentLength)
            var offset = 0
            while (offset < contentLength) {
                val read = input.read(payload, offset, contentLength - offset)
                if (read <= 0) return emitted
                offset += read
            }
            emitted += 1
            if (!onFrame(BinaryStreamFrame(contentType = contentType, bytes = payload, seq = seq, fps = fps))) {
                return emitted
            }
        }
        return emitted
    }

    /**
     * Connects to the Hub's adaptive 10-15fps binary frame stream for an active `LIVE_TAKEOVER` ticket.
     */
    fun streamTakeoverFrames(
        hubUrl: String,
        pairToken: String,
        ticketId: String,
        fps: Int = 12,
        onFrame: (BinaryStreamFrame) -> Boolean,
    ): Boolean {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: Exception) {
            return false
        }
        if (pairToken.isBlank() || ticketId.isBlank()) return false
        val safeFps = fps.coerceIn(1, 15)
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("$safeHub/api/handoffs/${java.net.URLEncoder.encode(ticketId, "UTF-8")}/stream?fps=$safeFps").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 15000
                setRequestProperty("Authorization", "Bearer $pairToken")
                setRequestProperty("Accept", "multipart/x-mixed-replace")
            }
            if (conn.responseCode !in 200..299) return false
            conn.inputStream.use { input ->
                parseMultipartFrames(input = input, boundary = "tiaraframe", onFrame = onFrame)
            }
            true
        } catch (_: Exception) {
            false
        } finally {
            conn?.disconnect()
        }
    }

    fun killAll(hubUrl: String, pairToken: String): Boolean = postAuthenticatedJson(
        hubUrl = hubUrl,
        pairToken = pairToken,
        path = "/api/kill-all",
        body = JSONObject(),
    )

    private fun postAuthenticatedJson(
        hubUrl: String,
        pairToken: String,
        path: String,
        body: JSONObject,
    ): Boolean {
        val safeHub = try {
            OtpExtractor.validateHubUrl(hubUrl)
        } catch (_: Exception) {
            return false
        }
        if (pairToken.isBlank()) return false
        val plainBody = body.toString()
        for (attempt in 0..1) {
            var conn: HttpURLConnection? = null
            try {
                val (contentType, wireBody) = prepareWirePayload(
                    safeHub = safeHub,
                    pairToken = pairToken,
                    method = "POST",
                    pathname = path,
                    plainJson = plainBody,
                    forceKeyRefresh = attempt > 0,
                )
                conn = (URL("$safeHub$path").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 5000
                    readTimeout = 5000
                    doOutput = true
                    setRequestProperty("Authorization", "Bearer $pairToken")
                    setRequestProperty("Content-Type", contentType)
                }
                conn.outputStream.use { os ->
                    os.write(wireBody.toByteArray(Charsets.UTF_8))
                }
                val code = conn.responseCode
                if (code == 409 && attempt == 0) {
                    hubKeyCache.remove(safeHub)
                    continue
                }
                return code in 200..299
            } catch (_: Exception) {
                return false
            } finally {
                conn?.disconnect()
            }
        }
        return false
    }
}
