package dev.opentiara.companion

import java.net.URI

/**
 * Deterministic OTP extractor and Hub URL guard matching OpenTiara's tiara-vault rules.
 * Never logs or persists raw SMS messages or extracted codes.
 */
object OtpExtractor {
    private val KEYWORD_REGEX = Regex(
        """(?:code|otp|pin|passcode|verification|verify|인증번호|인증코드|확인코드)[^\d\n]{0,20}(\d{4,8})\b""",
        RegexOption.IGNORE_CASE,
    )
    private val FALLBACK_SIX_DIGIT = Regex("""\b(\d{6})\b""")
    private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "::1", "[::1]")

    fun extract(rawMessage: String?): String? {
        if (rawMessage.isNullOrBlank()) return null
        KEYWORD_REGEX.find(rawMessage)?.let { return it.groupValues[1] }
        FALLBACK_SIX_DIGIT.find(rawMessage)?.let { return it.groupValues[1] }
        return null
    }

    fun isTailscaleCgnat(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it < 0 || it > 255 }) return false
        return octets[0] == 100 && octets[1] in 64..127
    }

    /**
     * Permits HTTPS endpoints (e.g. Cloudflare Tunnel) or private loopback/Tailscale HTTP.
     * Rejects cleartext public internet HTTP endpoints.
     */
    fun validateHubUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim().trimEnd('/')
        if (trimmed.isEmpty()) throw IllegalArgumentException("Hub URL is required.")
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("Malformed Hub URL.")
        }
        val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Missing URL scheme.")
        val host = uri.host?.lowercase() ?: throw IllegalArgumentException("Missing URL host.")

        val allowed = when (scheme) {
            "https" -> true
            "http" -> host in LOOPBACK_HOSTS || isTailscaleCgnat(host)
            else -> false
        }
        if (!allowed) {
            throw SecurityException("Cleartext public HTTP Hub URL rejected; use HTTPS, loopback, or Tailscale.")
        }
        return trimmed
    }
}
