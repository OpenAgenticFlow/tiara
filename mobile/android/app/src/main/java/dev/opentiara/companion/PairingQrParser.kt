package dev.opentiara.companion

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

enum class QrErrorCode {
    INVALID_QR_FORMAT,
    MISSING_PAIR_TOKEN,
    INSECURE_HUB_URL,
}

data class PairingPayload(
    val hubUrl: String,
    val pairToken: String,
    val allowedOrigin: String? = null,
)

sealed class QrParseResult {
    data class Success(val payload: PairingPayload) : QrParseResult()
    data class Failure(val code: QrErrorCode, val message: String) : QrParseResult()
}

/**
 * Pure-Kotlin parser for OpenTiara pairing QR payloads:
 *  - Terminal HTTPS / loopback URL: https://<host>/?pair=<token> or http://127.0.0.1:<port>/?pair=<token>
 *  - Custom deep link: opentiara://pair?hub=<hubUrl>&token=<pairToken>&origin=<allowedOrigin>
 */
object PairingQrParser {

    fun parse(rawQr: String?): QrParseResult {
        val trimmed = rawQr?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "Scanned QR code is empty.",
            )
        }

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "QR code is not a valid OpenTiara pairing URL.",
            )
        }

        val scheme = uri.scheme?.lowercase()
        return when (scheme) {
            "http", "https" -> parseHttpPairingUrl(uri)
            "opentiara" -> parseCustomScheme(uri)
            else -> QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "Unsupported QR format. Scan the pairing QR printed by OpenTiara.",
            )
        }
    }

    private fun parseHttpPairingUrl(uri: URI): QrParseResult {
        val authority = uri.rawAuthority?.takeIf { it.isNotBlank() }
            ?: return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "QR URL is missing a valid Hub host.",
            )

        val cleanPath = uri.rawPath?.trimEnd('/').orEmpty()
        val rawBaseHub = buildString {
            append(uri.scheme.lowercase())
            append("://")
            append(authority)
            if (cleanPath.isNotEmpty()) append(cleanPath)
        }

        val validatedHub = try {
            OtpExtractor.validateHubUrl(rawBaseHub)
        } catch (e: SecurityException) {
            return QrParseResult.Failure(
                code = QrErrorCode.INSECURE_HUB_URL,
                message = e.message ?: "Cleartext HTTP Hub URL rejected; use HTTPS or http://127.0.0.1.",
            )
        } catch (e: IllegalArgumentException) {
            return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = e.message ?: "Malformed Hub URL in QR code.",
            )
        }

        val params = parseQueryParams(uri.rawQuery) ?: return QrParseResult.Failure(
            code = QrErrorCode.INVALID_QR_FORMAT,
            message = "Malformed query parameters in QR code.",
        )

        val pairToken = params["pair"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: params["token"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: return QrParseResult.Failure(
                code = QrErrorCode.MISSING_PAIR_TOKEN,
                message = "QR code is missing the pairing token (?pair=...).",
            )

        val origin = (params["origin"] ?: params["allowed_origin"])?.trim()?.takeIf { it.isNotEmpty() }
        return QrParseResult.Success(
            PairingPayload(
                hubUrl = validatedHub,
                pairToken = pairToken,
                allowedOrigin = origin,
            ),
        )
    }

    private fun parseCustomScheme(uri: URI): QrParseResult {
        if (uri.host?.lowercase() != "pair") {
            return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "Unrecognized opentiara:// link. Expected opentiara://pair?...",
            )
        }

        val params = parseQueryParams(uri.rawQuery) ?: return QrParseResult.Failure(
            code = QrErrorCode.INVALID_QR_FORMAT,
            message = "Malformed query parameters in opentiara://pair QR code.",
        )

        val rawHub = params["hub"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = "opentiara://pair QR code is missing the hub parameter.",
            )

        val validatedHub = try {
            OtpExtractor.validateHubUrl(rawHub)
        } catch (e: SecurityException) {
            return QrParseResult.Failure(
                code = QrErrorCode.INSECURE_HUB_URL,
                message = e.message ?: "Cleartext HTTP Hub URL rejected; use HTTPS or http://127.0.0.1.",
            )
        } catch (e: IllegalArgumentException) {
            return QrParseResult.Failure(
                code = QrErrorCode.INVALID_QR_FORMAT,
                message = e.message ?: "Malformed Hub URL in QR code.",
            )
        }

        val pairToken = (params["token"] ?: params["pair"])?.trim()?.takeIf { it.isNotEmpty() }
            ?: return QrParseResult.Failure(
                code = QrErrorCode.MISSING_PAIR_TOKEN,
                message = "opentiara://pair QR code is missing the pairing token.",
            )

        val origin = (params["origin"] ?: params["allowed_origin"])?.trim()?.takeIf { it.isNotEmpty() }
        return QrParseResult.Success(
            PairingPayload(
                hubUrl = validatedHub,
                pairToken = pairToken,
                allowedOrigin = origin,
            ),
        )
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String>? {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        val result = linkedMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val rawKey = if (idx >= 0) pair.substring(0, idx) else pair
            val rawValue = if (idx >= 0) pair.substring(idx + 1) else ""
            try {
                val key = URLDecoder.decode(rawKey, StandardCharsets.UTF_8.name())
                val value = URLDecoder.decode(rawValue, StandardCharsets.UTF_8.name())
                if (key.isNotEmpty()) {
                    result[key] = value
                }
            } catch (_: Exception) {
                return null
            }
        }
        return result
    }
}
