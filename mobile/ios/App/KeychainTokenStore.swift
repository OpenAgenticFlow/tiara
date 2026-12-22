#if canImport(Security)
import Foundation
import OpenTiaraCore
import Security

/// Stores paired Hub URL and bearer token strictly in iOS Keychain
/// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) — zero plaintext in UserDefaults.
public enum KeychainTokenStore {
    private static let service = "dev.opentiara.companion"
    private static let accountURL = "hub_url"
    private static let accountToken = "pair_token"

    public static func save(_ config: PairingConfig) throws {
        try upsert(account: accountURL, value: config.hubURL.absoluteString)
        try upsert(account: accountToken, value: config.token)
    }

    public static func load() -> PairingConfig? {
        guard let urlStr = read(account: accountURL),
              let token = read(account: accountToken)
        else {
            return nil
        }
        return try? PairingConfig(hubURLString: urlStr, token: token)
    }

    public static func clear() {
        delete(account: accountURL)
        delete(account: accountToken)
    }

    private static func upsert(account: String, value: String) throws {
        delete(account: account)
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }

    private static func read(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data
        else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private static func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
#endif
