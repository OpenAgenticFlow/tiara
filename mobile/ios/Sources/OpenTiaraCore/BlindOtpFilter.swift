import Foundation

public struct ActiveOtpChallenge: Codable, Equatable, Sendable {
    public let runId: String?
    public let origin: String
    public let serviceHint: String?
    public let expiresAt: Int64?

    enum CodingKeys: String, CodingKey {
        case runId
        case origin
        case allowedOrigin
        case serviceHint
        case expiresAt
    }

    public init(runId: String? = nil, origin: String, serviceHint: String? = nil, expiresAt: Int64? = nil) {
        self.runId = runId
        self.origin = origin
        self.serviceHint = serviceHint
        self.expiresAt = expiresAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.runId = try c.decodeIfPresent(String.self, forKey: .runId)
        if let allowed = try c.decodeIfPresent(String.self, forKey: .allowedOrigin) {
            self.origin = allowed
        } else {
            self.origin = try c.decode(String.self, forKey: .origin)
        }
        self.serviceHint = try c.decodeIfPresent(String.self, forKey: .serviceHint)
        self.expiresAt = try c.decodeIfPresent(Int64.self, forKey: .expiresAt)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(runId, forKey: .runId)
        try c.encode(origin, forKey: .origin)
        try c.encodeIfPresent(serviceHint, forKey: .serviceHint)
        try c.encodeIfPresent(expiresAt, forKey: .expiresAt)
    }
}

/// Minimal PII-stripped OTP relay payload sent to `POST /api/otp/webhook`.
/// Redacts digits in String/Debug descriptions so OS logs never expose OTP codes.
public struct OtpRelayPayload: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let origin: String
    public let message: String
    public let source: String

    public init(origin: String, message: String, source: String) {
        self.origin = origin
        self.message = message
        self.source = source
    }

    public var description: String {
        "OtpRelayPayload(origin: \(origin), message: [REDACTED], source: \(source))"
    }

    public var debugDescription: String { description }
}

/// On-device zero-leak SMS/notification OTP filter mirroring OpenTiara Android Companion.
/// Drops idle or unrelated personal SMS messages locally with zero network relay, and
/// strips all personal PII before transmitting the matched 4-8 digit verification code.
public enum BlindOtpFilter {
    private static let genericTokens: Set<String> = [
        "com", "net", "org", "io", "co", "kr", "jp", "uk", "app", "dev", "www",
        "login", "auth", "secure", "account", "portal", "example", "localhost",
        "verification", "code", "otp", "sms", "text", "message",
    ]

    public static func extractOtpCode(from text: String) -> String? {
        let patterns = [
            "(?i)(?:code|otp|pin|passcode|인증번호|확인코드)[^0-9]{0,16}([0-9]{4,8})\\b",
            "\\b([0-9]{6})\\b",
            "\\b([0-9]{4,8})\\b",
        ]
        for pattern in patterns {
            guard let regex = try? NSRegularExpression(pattern: pattern) else { continue }
            let range = NSRange(text.startIndex..., in: text)
            if let match = regex.firstMatch(in: text, range: range),
               match.numberOfRanges >= 2,
               let codeRange = Range(match.range(at: 1), in: text) {
                return String(text[codeRange])
            }
        }
        return nil
    }

    public static func matchTokens(for challenge: ActiveOtpChallenge) -> [String] {
        var tokens: [String] = []
        if let host = URL(string: challenge.origin)?.host?.lowercased() {
            for part in host.split(whereSeparator: { $0 == "." || $0 == "-" }) {
                let token = String(part)
                if token.count >= 3 && !genericTokens.contains(token) {
                    tokens.append(token)
                }
            }
        }
        if let hint = challenge.serviceHint?.lowercased() {
            for part in hint.split(whereSeparator: { !$0.isLetter && !$0.isNumber }) {
                let token = String(part)
                if token.count >= 3 && !genericTokens.contains(token) {
                    tokens.append(token)
                }
            }
        }
        return Array(Set(tokens))
    }

    public static func matchAndStripPii(
        rawMessage: String,
        activeChallenges: [ActiveOtpChallenge],
        source: String = "ios_companion"
    ) -> OtpRelayPayload? {
        guard !activeChallenges.isEmpty else { return nil }
        guard let code = extractOtpCode(from: rawMessage) else { return nil }

        let lowered = rawMessage.lowercased()
        for challenge in activeChallenges {
            let tokens = matchTokens(for: challenge)
            if tokens.isEmpty {
                continue
            }
            if tokens.contains(where: { lowered.contains($0) }) {
                return OtpRelayPayload(
                    origin: challenge.origin,
                    message: "Verification code: \(code)",
                    source: source
                )
            }
        }
        return nil
    }
}
