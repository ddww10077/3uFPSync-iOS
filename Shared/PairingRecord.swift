import Foundation

enum PairingKind: String {
    case rppairing = "远程配对"
    case lockdown = "传统配对"
    case composite = "复合配对"

    /// Localized display name; `rawValue` stays the zh-Hans source string.
    var displayName: String {
        switch self {
        case .rppairing: return L("远程配对")
        case .lockdown: return L("传统配对")
        case .composite: return L("远程配对") + " + " + L("传统配对")
        }
    }

    /// Whether the file includes the classic lockdown half needed by the
    /// VPN-free direct route.
    var hasLockdown: Bool { self == .lockdown || self == .composite }

    /// Whether the file includes the RPPairing half used by the loopback RSD
    /// fallback.
    var hasRPPairing: Bool { self == .rppairing || self == .composite }
}

/// Recognises pairing files from their plist keys. Kept Foundation-only so it
/// can be exercised by the protocol tests without the device FFI.
enum PairingRecord {
    static func detectKind(data: Data) -> PairingKind? {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else { return nil }
        let hasRPPairing = dict["private_key"] != nil
            && dict["public_key"] != nil
            && dict["identifier"] != nil
        let lockdownKeys = ["WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
                            "HostID", "RootCertificate", "UDID", "EscrowBag",
                            "HostCertificate", "DeviceCertificate"]
        let hasLockdown = lockdownKeys.allSatisfy { dict[$0] != nil }
        if hasRPPairing && hasLockdown { return .composite }
        if hasRPPairing { return .rppairing }
        if hasLockdown { return .lockdown }
        return nil
    }
}
