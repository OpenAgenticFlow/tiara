package dev.opentiara.companion

import java.net.URI

/**
 * Deterministic OTP extractor and Hub URL guard matching OpenTiara's network_security_config.
 * Never logs or persists raw SMS/notification messages or extracted codes.
 */
object OtpExtractor {
    private val KEYWORD_REGEX = Regex(
        """(?:code|otp|pin|passcode|verification|verify|인증번호|인증코드|확인코드)[^\d\n]{0,20}(\d{4,8})\b""",
        RegexOption.IGNORE_CASE,
    )
    private val FALLBACK_SIX_DIGIT = Regex("""\b(\d{6})\b""")
    private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "::1", "[::1]")
    private val TOKEN_SPLIT_REGEX = Regex("""[^a-z0-9가-힣]+""")
    private val GENERIC_TOKENS = setOf(
        "http", "https", "www", "com", "org", "net", "io", "app", "dev", "co", "kr",
        "example", "localhost", "127", "2fa", "otp", "code", "pin", "login", "auth",
        "portal", "verify", "verification", "security", "account", "service", "the", "for", "and",
    )

    fun extract(rawMessage: String?): String? {
        if (rawMessage.isNullOrBlank()) return null
        KEYWORD_REGEX.find(rawMessage)?.let { return it.groupValues[1] }
        FALLBACK_SIX_DIGIT.find(rawMessage)?.let { return it.groupValues[1] }
        return null
    }

    /**
     * Dynamically matches an incoming SMS/notification body against the Hub's currently active
     * AWAITING_OTP challenges. Returns null if no challenge is open, if the message does not match
     * the active service/origin tokens (preventing unrelated personal SMS leakage), or if ambiguous.
     */
    fun matchActiveChallenge(
        rawMessage: String?,
        challenges: List<ActiveOtpChallenge>,
        originFilterCsv: String = "",
    ): ActiveOtpChallenge? {
        if (rawMessage.isNullOrBlank() || challenges.isEmpty()) return null

        val allowedSet = originFilterCsv
            .split(',', '\n', ' ')
            .map { it.trim().trimEnd('/').lowercase() }
            .filter { it.isNotEmpty() }
            .toSet()

        val eligible = if (allowedSet.isEmpty()) {
            challenges
        } else {
            challenges.filter { it.allowedOrigin.trim().trimEnd('/').lowercase() in allowedSet }
        }
        if (eligible.isEmpty()) return null

        val lowerMsg = rawMessage.lowercase()
        val tokenMap = eligible.associateWith { extractChallengeTokens(it) }
        val matched = eligible.filter { ch ->
            val tokens = tokenMap[ch].orEmpty()
            tokens.isNotEmpty() && tokens.any { tok -> lowerMsg.contains(tok) }
        }

        if (matched.size == 1) return matched.first()
        if (matched.size > 1) return null

        // If no challenge had any meaningful tokens (e.g. bare loopback sandbox without serviceHint),
        // allow delivery only when there is a single unambiguous active challenge.
        val anyHasTokens = tokenMap.values.any { it.isNotEmpty() }
        if (!anyHasTokens && eligible.size == 1) {
            return eligible.first()
        }
        return null
    }

    internal fun extractChallengeTokens(challenge: ActiveOtpChallenge): Set<String> {
        val tokens = linkedSetOf<String>()
        if (challenge.serviceHint.isNotBlank()) {
            for (part in challenge.serviceHint.lowercase().split(TOKEN_SPLIT_REGEX)) {
                if (part.length >= 3 && part !in GENERIC_TOKENS && !part.all { it.isDigit() }) {
                    tokens.add(part)
                }
            }
        }
        try {
            val host = URI(challenge.allowedOrigin).host?.lowercase().orEmpty()
            if (host.isNotEmpty() && !isLoopbackHost(host)) {
                for (part in host.split('.')) {
                    if (part.length >= 3 && part !in GENERIC_TOKENS && !part.all { it.isDigit() }) {
                        tokens.add(part)
                    }
                }
            }
        } catch (_: Exception) {
            // Ignore malformed origin
        }
        return tokens
    }

    fun isLoopbackHost(host: String): Boolean {
        return host.trim().lowercase() in LOOPBACK_HOSTS
    }

    /**
     * Reconciles with network_security_config.xml:
     * - Permits HTTPS endpoints (e.g., tailscale serve HTTPS, Tailscale MagicDNS HTTPS, Cloudflare Tunnel).
     * - Permits cleartext HTTP strictly for loopback hosts (127.0.0.1, localhost, [::1]) for adb reverse.
     * - Rejects cleartext HTTP for non-loopback hosts (including 100.x.y.z) with SecurityException.
     */
    fun validateHubUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim().trimEnd('/')
        if (trimmed.isEmpty()) throw IllegalArgumentException("Hub URL is required.")
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            throw IllegalArgumentException("Malformed Hub URL.")
        }
        val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Missing URL scheme.")
        val host = uri.host?.lowercase() ?: throw IllegalArgumentException("Missing URL host.")

        val allowed = when (scheme) {
            "https" -> true
            "http" -> isLoopbackHost(host)
            else -> false
        }
        if (!allowed) {
            throw SecurityException(
                "Cleartext HTTP to non-loopback host '$host' is blocked by Android network security. " +
                    "Use HTTPS (tailscale serve or Cloudflare Tunnel) for remote access, or http://127.0.0.1 via adb reverse.",
            )
        }
        return trimmed
    }
}
