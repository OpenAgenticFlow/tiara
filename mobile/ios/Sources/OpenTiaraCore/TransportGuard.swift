import Foundation

public enum TransportGuardError: Error, Equatable, LocalizedError {
    case invalidURL
    case embeddedCredentials
    case insecureRemoteHTTP(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Hub URL is invalid."
        case .embeddedCredentials:
            return "Embedded URL credentials (user@host) are forbidden."
        case .insecureRemoteHTTP(let host):
            return "Remote Hub host '\(host)' requires HTTPS (Cloudflare Tunnel or Tailscale Serve)."
        }
    }
}

/// Enforces HHP v1.0 mobile transport security: HTTPS for all remote hosts,
/// permitting plain HTTP strictly for loopback or Tailscale CGNAT (100.64.0.0/10).
public enum TransportGuard {
    private static let loopbackHosts: Set<String> = ["127.0.0.1", "localhost", "::1", "[::1]"]

    public static func isTailscaleCgnat(_ host: String) -> Bool {
        let parts = host.split(separator: ".")
        guard parts.count == 4,
              let a = Int(parts[0]),
              let b = Int(parts[1]),
              let c = Int(parts[2]),
              let d = Int(parts[3]),
              (0...255).contains(c),
              (0...255).contains(d)
        else {
            return false
        }
        return a == 100 && (64...127).contains(b)
    }

    public static func validateHubURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty,
              let url = components.url
        else {
            throw TransportGuardError.invalidURL
        }

        if components.user != nil || components.password != nil {
            throw TransportGuardError.embeddedCredentials
        }

        if scheme == "https" {
            return url
        }

        if scheme == "http" && (loopbackHosts.contains(host) || isTailscaleCgnat(host)) {
            return url
        }

        throw TransportGuardError.insecureRemoteHTTP(host)
    }
}
