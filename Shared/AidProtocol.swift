import Foundation

/// Wire format for the experimental `aid` authorization service
/// (`aid.aidserv.cn`). Foundation-only so the JSON request/response shapes can
/// be unit-tested on the host without the device FFI.
///
/// The flow mirrors 3uTools AirFair sync:
///   GenerateGrappa -> ATC RequestingSync -> afsync.rq/.sig -> GenerateRS ->
///   afsync.rs/.sig -> FinishedSyncingMetadata.
enum AidProtocol {
    struct Failure: LocalizedError {
        enum Kind {
            case invalidInput
            case serverRejected
            case invalidResponse
        }

        let message: String
        var kind: Kind = .invalidResponse
        var errorDescription: String? { message }

        init(message: String, kind: Kind = .invalidResponse) {
            self.message = message
            self.kind = kind
        }
    }

    struct GrappaResult {
        let grappa: Data
        let sessionID: Int64
    }

    struct Step3Result {
        let rs: Data
        let rsSig: Data
    }

    static let baseURLString = "http://aid.aidserv.cn"
    static let generateGrappaPath = "/AppleRemoteAuth.aid/GenerateGrappa"
    static let generateRSPath = "/AppleRemoteAuth.aid/GenerateRS"

    /// aid's own client sends the raw UDID string returned by the device
    /// (often with the 8-16 dash); keep that form so GenerateGrappa and
    /// GenerateRS send the exact same GUID that the device used in `rq`.
    static func aidUDID(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = value.replacingOccurrences(of: "-", with: "")
        guard !value.isEmpty, !hex.isEmpty, hex.allSatisfy({ $0.isHexDigit }) else { return nil }
        return value
    }


    /// aid-cli's `service --ipa` reads DSPersonID / PurchaserID from
    /// iTunesMetadata.plist and uses it as the DSID. Also accept the nested
    /// `com.apple.iTunesStore.downloadInfo.accountInfo.DSPersonID` shape that
    /// appears in App Store IPAs.
    static func extractDSID(fromITunesMetadata data: Data) -> (dsid: Int64, source: String)? {
        guard let plist = try? PropertyListSerialization.propertyList(
            from: data, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        func positive(_ value: Any?) -> Int64? {
            guard let number = value as? NSNumber else { return nil }
            let dsid = number.int64Value
            return dsid > 0 ? dsid : nil
        }
        if let dsid = positive(plist["DSPersonID"]) { return (dsid, "DSPersonID") }
        if let dsid = positive(plist["PurchaserID"]) { return (dsid, "PurchaserID") }
        if let info = plist["com.apple.iTunesStore.downloadInfo"] as? [String: Any],
           let account = info["accountInfo"] as? [String: Any],
           let dsid = positive(account["DSPersonID"]) {
            return (dsid, "downloadInfo.accountInfo.DSPersonID")
        }
        if let account = plist["accountInfo"] as? [String: Any],
           let dsid = positive(account["DSPersonID"]) {
            return (dsid, "accountInfo.DSPersonID")
        }
        return nil
    }

    static func makeGenerateGrappaBody(udid: String) throws -> Data {
        guard let normalized = aidUDID(udid) else {
            throw Failure(message: "invalid UDID", kind: .invalidInput)
        }
        return try JSONSerialization.data(withJSONObject: ["udid": normalized],
                                          options: [.sortedKeys])
    }

    static func parseGenerateGrappaResponse(_ data: Data) throws -> GrappaResult {
        let object = try parseJSONObject(data)
        guard boolValue(object["ret"]) == true else {
            throw Failure(message: serverMessage(object) ?? "server returned ret=false", kind: .serverRejected)
        }
        guard let encoded = object["grappaData"] as? String,
              let grappa = Data(base64Encoded: encoded) else {
            throw Failure(message: "missing or invalid grappaData", kind: .invalidResponse)
        }
        guard !grappa.isEmpty else {
            throw Failure(message: "empty grappaData", kind: .invalidResponse)
        }
        guard let sessionNumber = object["grappa_session_id"] as? NSNumber else {
            throw Failure(message: "missing grappa_session_id", kind: .invalidResponse)
        }
        let sessionID = sessionNumber.int64Value
        guard sessionID >= 0 else {
            throw Failure(message: "invalid grappa_session_id", kind: .invalidInput)
        }
        return GrappaResult(grappa: grappa, sessionID: sessionID)
    }

    static func makeGenerateRSBody(deviceType: UInt32,
                                   keyTypeSupport: UInt32,
                                   udid: String,
                                   certificate: Data,
                                   readyGrappa: Data,
                                   rq: Data,
                                   rqSig: Data,
                                   sessionID: Int64,
                                   dsid: Int64) throws -> Data {
        guard let normalized = aidUDID(udid) else {
            throw Failure(message: "invalid UDID", kind: .invalidInput)
        }
        guard sessionID >= 0 else {
            throw Failure(message: "invalid grappa_session_id", kind: .invalidInput)
        }
        guard dsid >= 0 else {
            throw Failure(message: "invalid dsid", kind: .invalidInput)
        }
        guard !certificate.isEmpty, !readyGrappa.isEmpty, !rq.isEmpty, !rqSig.isEmpty else {
            throw Failure(message: "missing FairPlay/AirFair input", kind: .invalidInput)
        }
        let object: [String: Any] = [
            "rq_data": rq.base64EncodedString(),
            "rq_sig_data": rqSig.base64EncodedString(),
            "grappa_session_id": NSNumber(value: sessionID),
            "fair_play_certificate": certificate.base64EncodedString(),
            "fair_device_type": NSNumber(value: deviceType),
            "KeyTypeSupportVersion": NSNumber(value: keyTypeSupport),
            "fair_play_guid": normalized,
            "grappa": readyGrappa.base64EncodedString(),
            "dsid": NSNumber(value: dsid),
        ]
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    static func parseGenerateRSResponse(_ data: Data) throws -> Step3Result {
        let object = try parseJSONObject(data)
        guard boolValue(object["ret"]) == true else {
            throw Failure(message: serverMessage(object) ?? "server returned ret=false", kind: .serverRejected)
        }
        guard let rsString = object["rs_data"] as? String,
              let rsSigString = object["rs_sig_data"] as? String,
              let rs = Data(base64Encoded: rsString),
              let rsSig = Data(base64Encoded: rsSigString),
              !rs.isEmpty, !rsSig.isEmpty else {
            throw Failure(message: "missing or invalid rs_data/rs_sig_data", kind: .invalidResponse)
        }
        return Step3Result(rs: rs, rsSig: rsSig)
    }

    // MARK: - Helpers

    private static func parseJSONObject(_ data: Data) throws -> [String: Any] {
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw Failure(message: "invalid JSON", kind: .invalidResponse)
        }
        guard let dictionary = object as? [String: Any] else {
            throw Failure(message: "JSON root is not an object", kind: .invalidResponse)
        }
        return dictionary
    }

    private static func boolValue(_ value: Any?) -> Bool? {
        if let value = value as? Bool { return value }
        if let value = value as? NSNumber { return value.boolValue }
        return nil
    }

    private static func serverMessage(_ object: [String: Any]) -> String? {
        for key in ["msg", "message", "error"] {
            if let text = object[key] as? String, !text.isEmpty { return text }
        }
        return nil
    }
}
