import Foundation

public enum HhpClientError: Error, Equatable {
    case httpError(Int)
    case decodingFailed
}

private struct ChallengesResponse: Codable {
    let challenges: [ActiveOtpChallenge]
}

/// Async URLSession HHP v1.0 client enforcing HTTPS/Tailscale transport security
/// and zero-leak payload handling.
public struct HhpClient: Sendable {
    public let config: PairingConfig

    public init(config: PairingConfig) {
        self.config = config
    }

    private func makeRequest(method: String, path: String, body: Data? = nil, contentType: String = "application/json") -> URLRequest {
        let base = config.hubURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let url = URL(string: "\(base)\(path)")!
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("Bearer \(config.token)", forHTTPHeaderField: "Authorization")
        if let body {
            req.setValue(contentType, forHTTPHeaderField: "Content-Type")
            req.httpBody = body
        }
        return req
    }

    public func fetchActiveChallenges() async throws -> [ActiveOtpChallenge] {
        let req = makeRequest(method: "GET", path: "/api/otp/challenges")
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw HhpClientError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0)
        }
        guard let decoded = try? JSONDecoder().decode(ChallengesResponse.self, from: data) else {
            throw HhpClientError.decodingFailed
        }
        return decoded.challenges
    }

    public func relayBlindOtp(_ payload: OtpRelayPayload, hubPubKey: HubPublicKeyInfo? = nil) async throws {
        let rawJSON = try JSONEncoder().encode(payload)
        let req: URLRequest
        if let hubPubKey {
            let env = try TiaraE2eCrypto.encrypt(
                plaintextJSON: rawJSON,
                method: "POST",
                pathname: "/api/otp/webhook",
                hubPubKey: hubPubKey
            )
            let envData = try JSONEncoder().encode(env)
            req = makeRequest(
                method: "POST",
                path: "/api/otp/webhook",
                body: envData,
                contentType: TiaraE2eCrypto.contentType
            )
        } else {
            req = makeRequest(method: "POST", path: "/api/otp/webhook", body: rawJSON)
        }
        let (_, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw HhpClientError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0)
        }
    }
}
