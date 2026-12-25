import Foundation
import Security

/// Persists the first successful authorization in the Keychain so it survives
/// app uninstalls, pairing-file changes, and app updates.
struct AuthorizationRecord: Codable, Equatable {
    let firstAuthorizedAt: Date
    let udid: String
}

enum AuthorizationStore {
    private static let service = "com.sociart.fpsync.authorization"
    private static let account = "device-authorization"

    static func load() -> AuthorizationRecord? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(AuthorizationRecord.self, from: data)
    }

    /// Saves a new authorization. If this device already has a record, its
    /// first authorization date is preserved and returned.
    @discardableResult
    static func save(udid: String, date: Date = Date()) -> Date {
        if let existing = load(), existing.udid.caseInsensitiveCompare(udid) == .orderedSame {
            return existing.firstAuthorizedAt
        }
        let record = AuthorizationRecord(firstAuthorizedAt: date, udid: udid)
        guard let data = try? JSONEncoder().encode(record) else { return date }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let addStatus = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        }
        return date
    }
}
