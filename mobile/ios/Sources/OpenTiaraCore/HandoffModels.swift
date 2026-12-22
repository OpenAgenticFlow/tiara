import Foundation

public enum HandoffStatus: String, Codable, Equatable, Sendable {
    case queued = "QUEUED"
    case awaitingOtp = "AWAITING_OTP"
    case pausedForHuman = "PAUSED_FOR_HUMAN"
    case liveTakeover = "LIVE_TAKEOVER"
    case completed = "COMPLETED"
    case approved = "APPROVED"
    case rejected = "REJECTED"
    case expired = "EXPIRED"
    case killed = "KILLED"
}

public struct HandoffTicket: Codable, Equatable, Sendable {
    public let id: String
    public let kind: String
    public let status: HandoffStatus
    public let origin: String
    public let action: String?
    public let summary: String?
    public let riskLevel: String?
    public let approvalNonce: String?
    public let expiresAt: Int64?

    public init(
        id: String,
        kind: String,
        status: HandoffStatus,
        origin: String,
        action: String? = nil,
        summary: String? = nil,
        riskLevel: String? = nil,
        approvalNonce: String? = nil,
        expiresAt: Int64? = nil
    ) {
        self.id = id
        self.kind = kind
        self.status = status
        self.origin = origin
        self.action = action
        self.summary = summary
        self.riskLevel = riskLevel
        self.approvalNonce = approvalNonce
        self.expiresAt = expiresAt
    }
}

public struct PairingConfig: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let hubURL: URL
    public let token: String

    public init(hubURLString: String, token: String) throws {
        self.hubURL = try TransportGuard.validateHubURL(hubURLString)
        self.token = token
    }

    public var description: String {
        "PairingConfig(hubURL: \(hubURL.absoluteString), token: [REDACTED])"
    }

    public var debugDescription: String { description }
}
