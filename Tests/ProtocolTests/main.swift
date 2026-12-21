import Darwin
import Foundation

private var failures = 0

private func expect(_ condition: Bool, _ message: String) {
    if condition {
        print("ok - \(message)")
    } else {
        failures += 1
        print("FAIL - \(message)")
    }
}

private func expectThrows(_ label: String, _ body: () throws -> Void) {
    do {
        try body()
        failures += 1
        print("FAIL - \(label) (did not throw)")
    } catch {
        print("ok - \(label)")
    }
}

private func le32(_ value: UInt32) -> Data {
    var little = value.littleEndian
    var data = Data()
    withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
    return data
}

private func expectLE32(_ data: Data, _ offset: Int, _ value: UInt32) -> Bool {
    data.subdata(in: offset..<(offset + 4)) == le32(value)
}

// MARK: - CRC-16/XMODEM

let check = ThreeUPack.crc16(Data("123456789".utf8))
expect(check == 0x31C3, "CRC-16/XMODEM check value for 123456789 is 0x31C3 (got \(String(format: "%04x", check)))")

// MARK: - Pack roundtrip

expect(ThreeUPack.normalizedUDIDHex("00008110-000A1C2E0E61801E") == "00008110000A1C2E0E61801E",
       "UDID dashes removed, uppercase hex preserved")
expect(ThreeUPack.normalizedUDIDHex("not-a-udid") == nil, "non-hex UDID rejected")

let udid = "0123456789abcdef01234567"
let region = ThreeUPack.step2Region(udidHex: udid)
expect(ThreeUPack.readUInt32(region, 0) == 24, "step2 region starts with little-endian 24")
expect(region.subdata(in: 4..<28) == Data(udid.utf8), "step2 region carries ASCII UDID")

let body = ThreeUPack.makePack(region: region, kind: ThreeUPack.step2RequestKind)
expect(body.count == 12 + region.count, "pack size is header + region")
expect(ThreeUPack.readUInt32(body, 0) == ThreeUPack.magic, "pack magic")
expect(ThreeUPack.readUInt16(body, 4) == 0x64D2, "pack type is 0x64d2")
expect(ThreeUPack.readUInt16(body, 6) == ThreeUPack.crc16(region), "pack CRC matches region")
expect(ThreeUPack.readUInt32(body, 8) == UInt32(region.count), "pack length matches region")

let parsed = try! ThreeUPack.parsePack(body)
expect(parsed.kind == 0x64D2 && parsed.payload == region && parsed.crcMatches, "parsePack roundtrip")

expectThrows("parsePack rejects bad magic") {
    var bad = body
    bad[bad.startIndex] = 0x00
    _ = try ThreeUPack.parsePack(bad)
}
expectThrows("parsePack rejects truncation") {
    _ = try ThreeUPack.parsePack(Data(body.dropLast()))
}

// MARK: - Step 2 response

var responseRegion = Data()
var valueLE = UInt32(0x1234_5678).littleEndian
withUnsafeBytes(of: &valueLE) { responseRegion.append(contentsOf: $0) }
let grappa = Data((0..<84).map { UInt8($0) })
var grappaLengthLE = UInt32(grappa.count).littleEndian
withUnsafeBytes(of: &grappaLengthLE) { responseRegion.append(contentsOf: $0) }
responseRegion.append(grappa)
let response = ThreeUPack.makePack(region: responseRegion, kind: ThreeUPack.step2ResponseKind)
let step2 = try! ThreeUPack.parseStep2Response(response)
expect(step2.value == 0x1234_5678, "step2 value parsed")
expect(step2.grappa == grappa, "step2 grappa parsed")
expect(step2.crcMatches, "step2 CRC matches")

var errorResponse = Data([0x91, 0x78, 0x46, 0x35, 0xC9, 0x07])
errorResponse.append(contentsOf: [UInt8](repeating: 0, count: 6))
expectThrows("step2 error byte 0xc9 throws") {
    _ = try ThreeUPack.parseStep2Response(errorResponse)
}
expectThrows("step2 wrong kind throws") {
    _ = try ThreeUPack.parseStep2Response(ThreeUPack.makePack(region: responseRegion, kind: 0x64CC))
}

// MARK: - Step 3 request region

expect(ThreeUPack.step3RequestKind == 0x64CC, "step3 request kind is 0x64cc")
expect(ThreeUPack.step3ResponseKind == 0x64CD, "step3 response kind is 0x64cd")
expect(ThreeUPack.step3ErrorKind == 0x64CF, "step3 error kind is 0x64cf")
expect(ThreeUPack.step3ErrorCodeKind == 0x64C9, "step3 error-code kind is 0x64c9")

let step3UDID = "00008110-000A1C2E0E61801E"
let expectedUDIDBytes = Data([0x00, 0x00, 0x81, 0x10, 0x00, 0x0A,
                              0x1C, 0x2E, 0x0E, 0x61, 0x80, 0x1E])
let cert = Data([0x01, 0x02, 0x03, 0x04, 0x05])
let readyGrappa = Data((0..<84).map { UInt8(0x80 + ($0 % 64)) })
let rq = Data("afsync-rq-payload".utf8)
let rqSig = Data("afsync-rq-sig".utf8)

let step3Region = try! ThreeUPack.buildStep3Region(
    deviceType: 358,
    keyTypeSupport: 1004,
    step2Value: 0x1234_5678,
    udidHex: step3UDID,
    certificate: cert,
    readyGrappa: readyGrappa,
    rq: rq,
    rqSig: rqSig)
var step3Cursor = 0
expect(expectLE32(step3Region, step3Cursor, 358), "step3 region deviceType at offset 0")
step3Cursor += 4
expect(expectLE32(step3Region, step3Cursor, 1004), "step3 region keyTypeSupport at offset 4")
step3Cursor += 4
expect(expectLE32(step3Region, step3Cursor, 0x1234_5678), "step3 region step2Value at offset 8")
step3Cursor += 4
expect(expectLE32(step3Region, step3Cursor, 12), "step3 region UDID byte length is 12")
step3Cursor += 4
expect(step3Region.subdata(in: step3Cursor..<(step3Cursor + 12)) == expectedUDIDBytes,
       "step3 region decodes uppercase UDID hex to 12 bytes")
step3Cursor += 12
expect(expectLE32(step3Region, step3Cursor, UInt32(cert.count)), "step3 region cert length")
step3Cursor += 4
expect(step3Region.subdata(in: step3Cursor..<(step3Cursor + cert.count)) == cert,
       "step3 region cert bytes")
step3Cursor += cert.count
expect(expectLE32(step3Region, step3Cursor, UInt32(readyGrappa.count)),
       "step3 region readyGrappa length")
step3Cursor += 4
expect(step3Region.subdata(in: step3Cursor..<(step3Cursor + readyGrappa.count)) == readyGrappa,
       "step3 region readyGrappa bytes")
step3Cursor += readyGrappa.count
expect(expectLE32(step3Region, step3Cursor, UInt32(rq.count)), "step3 region rq length")
step3Cursor += 4
expect(step3Region.subdata(in: step3Cursor..<(step3Cursor + rq.count)) == rq,
       "step3 region rq bytes")
step3Cursor += rq.count
expect(expectLE32(step3Region, step3Cursor, UInt32(rqSig.count)), "step3 region rqSig length")
step3Cursor += 4
expect(step3Region.subdata(in: step3Cursor..<(step3Cursor + rqSig.count)) == rqSig,
       "step3 region rqSig bytes")
step3Cursor += rqSig.count
expect(step3Region.count == step3Cursor, "step3 region has exact total length")

let lowercaseStep3Region = try! ThreeUPack.buildStep3Region(
    deviceType: 358,
    keyTypeSupport: 1004,
    step2Value: 0x1234_5678,
    udidHex: "00008110000a1c2e0e61801e",
    certificate: cert,
    readyGrappa: readyGrappa,
    rq: rq,
    rqSig: rqSig)
expect(lowercaseStep3Region == step3Region, "step3 UDID hex decoding is case-insensitive")

expectThrows("buildStep3Region rejects non-hex UDID") {
    _ = try ThreeUPack.buildStep3Region(deviceType: 1, keyTypeSupport: 1, step2Value: 1,
                                        udidHex: "zzzz", certificate: cert,
                                        readyGrappa: readyGrappa, rq: rq, rqSig: rqSig)
}
expectThrows("buildStep3Region rejects odd-length UDID hex") {
    _ = try ThreeUPack.buildStep3Region(deviceType: 1, keyTypeSupport: 1, step2Value: 1,
                                        udidHex: "ABC", certificate: cert,
                                        readyGrappa: readyGrappa, rq: rq, rqSig: rqSig)
}

// MARK: - Step 3 response

let rs = Data((0..<64).map { UInt8($0) })
let rsSig = Data((0..<21).map { UInt8(0xA0 + $0) })
let numbers = Data("1,2,3,4,5,7,10,14,19,32,36".utf8)
var step3ResponseRegion = Data()
step3ResponseRegion.append(le32(UInt32(rs.count)))
step3ResponseRegion.append(rs)
step3ResponseRegion.append(le32(UInt32(rsSig.count)))
step3ResponseRegion.append(rsSig)
step3ResponseRegion.append(le32(UInt32(numbers.count)))
step3ResponseRegion.append(numbers)
step3ResponseRegion.append(Data([0xDE, 0xAD, 0xBE, 0xEF])) // trailing bytes are ignored

let step3Response = ThreeUPack.makePack(region: step3ResponseRegion,
                                        kind: ThreeUPack.step3ResponseKind)
let step3Parsed = try! ThreeUPack.parseStep3Response(step3Response)
expect(step3Parsed.rs == rs, "step3 rs parsed")
expect(step3Parsed.rsSig == rsSig, "step3 rs.sig parsed")
expect(step3Parsed.numbers == numbers, "step3 numbers parsed")
expect(step3Parsed.crcMatches, "step3 CRC matches")
expect(step3Parsed.rs.count == 64 && step3Parsed.rsSig.count == 21
       && step3Parsed.numbers.count == numbers.count,
       "step3 parsed lengths exact (trailing ignored)")

var badCRCResponse = step3Response
let badCRCIndex = badCRCResponse.startIndex + 6
badCRCResponse[badCRCIndex] = badCRCResponse[badCRCIndex] ^ 0xFF
let step3BadCRC = try! ThreeUPack.parseStep3Response(badCRCResponse)
expect(!step3BadCRC.crcMatches, "step3 CRC mismatch reports crcMatches=false")
expect(step3BadCRC.rs == rs && step3BadCRC.rsSig == rsSig && step3BadCRC.numbers == numbers,
       "step3 CRC mismatch is non-fatal and payload still parses")

let errorText = "设备认证失败"
var errorStringRegion = le32(UInt32(errorText.utf8.count))
errorStringRegion.append(Data(errorText.utf8))
let errorStringPack = ThreeUPack.makePack(region: errorStringRegion, kind: ThreeUPack.step3ErrorKind)
do {
    _ = try ThreeUPack.parseStep3Response(errorStringPack)
    failures += 1
    print("FAIL - step3 0x64cf error string throws (did not throw)")
} catch {
    expect(error.localizedDescription.contains(errorText),
           "step3 0x64cf error string is included in the thrown message")
}

let errorCodePack = ThreeUPack.makePack(region: Data([0x00, 0x33]),
                                        kind: ThreeUPack.step3ErrorCodeKind)
do {
    _ = try ThreeUPack.parseStep3Response(errorCodePack)
    failures += 1
    print("FAIL - step3 0x64c9 error code throws (did not throw)")
} catch {
    expect(error.localizedDescription.contains("0x33"),
           "step3 0x64c9 regional error code is included in the thrown message")
}

var rawErrorResponse = Data([0x91, 0x78, 0x46, 0x35, 0xC9, 0x07])
rawErrorResponse.append(contentsOf: [UInt8](repeating: 0, count: 6))
expectThrows("step3 raw error byte 0xc9 throws") {
    _ = try ThreeUPack.parseStep3Response(rawErrorResponse)
}
expectThrows("step3 wrong kind throws") {
    _ = try ThreeUPack.parseStep3Response(
        ThreeUPack.makePack(region: step3ResponseRegion, kind: ThreeUPack.step3RequestKind))
}
expectThrows("step3 bad magic throws") {
    var bad = step3Response
    bad[bad.startIndex] = 0x00
    _ = try ThreeUPack.parseStep3Response(bad)
}
expectThrows("step3 truncated pack throws") {
    _ = try ThreeUPack.parseStep3Response(Data(step3Response.dropLast()))
}
let truncatedRegionPayload = le32(100) + Data([0x01, 0x02, 0x03])
expectThrows("step3 truncated rs field throws") {
    _ = try ThreeUPack.parseStep3Response(
        ThreeUPack.makePack(region: truncatedRegionPayload, kind: ThreeUPack.step3ResponseKind))
}

// MARK: - ATC framing

let frameA = try! AtcFraming.encode(command: "Capabilities", session: 0, params: ["X": 1])
let frameB = try! AtcFraming.encode(command: "RequestingSync", session: 1,
                                   params: ["HostInfo": ["Version": "12.6.0.100"]])

// Feed one frame byte by byte.
var pending = Data()
var extracted: [String: Any]?
for byte in frameA {
    pending.append(byte)
    switch AtcFraming.extract(from: &pending) {
    case .frame(let dict):
        extracted = dict
    case .needMore:
        break
    case .invalid(let reason):
        failures += 1
        print("FAIL - unexpected invalid frame: \(reason)")
    }
}
expect(extracted?["Command"] as? String == "Capabilities", "byte-by-byte frame decodes")
expect(pending.isEmpty, "buffer consumed after frame decode")

// Two frames glued together.
var two = frameA
two.append(frameB)
switch AtcFraming.extract(from: &two) {
case .frame(let first):
    expect(first["Command"] as? String == "Capabilities", "first glued frame")
default:
    expect(false, "first glued frame")
}
switch AtcFraming.extract(from: &two) {
case .frame(let second):
    expect(second["Command"] as? String == "RequestingSync", "second glued frame")
default:
    expect(false, "second glued frame")
}
expect(two.isEmpty, "both glued frames consumed")

// Bad length.
var badFrame = Data([0xFF, 0xFF, 0xFF, 0xFF])
switch AtcFraming.extract(from: &badFrame) {
case .invalid:
    print("ok - oversized frame rejected")
default:
    failures += 1
    print("FAIL - oversized frame rejected")
}

// MARK: - Pairing file detection

let rpRecord: [String: Any] = ["private_key": Data([1]), "public_key": Data([2]), "identifier": "abc"]
let rpData = try! PropertyListSerialization.data(fromPropertyList: rpRecord, format: .binary, options: 0)
expect(PairingRecord.detectKind(data: rpData) == .rppairing, "rppairing record detected")

let lockdownKeys = ["WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
                    "HostID", "RootCertificate", "UDID", "EscrowBag",
                    "HostCertificate", "DeviceCertificate"]
let lockdownRecord = Dictionary(uniqueKeysWithValues: lockdownKeys.map { ($0, "x") })
let lockdownData = try! PropertyListSerialization.data(fromPropertyList: lockdownRecord,
                                                      format: .binary, options: 0)
expect(PairingRecord.detectKind(data: lockdownData) == .lockdown, "lockdown record detected")
expect(PairingRecord.detectKind(data: Data("not a plist".utf8)) == nil, "garbage rejected")

// MARK: - aid protocol

let aidGrappaBody = try! AidProtocol.makeGenerateGrappaBody(udid: "00008110-000A1C2E0E61801E")
let aidGrappaObject = try! JSONSerialization.jsonObject(with: aidGrappaBody) as! [String: Any]
expect(aidGrappaObject["udid"] as? String == "00008110-000A1C2E0E61801E", "aid request preserves raw UDID")
expectThrows("aid request rejects non-hex UDID") {
    _ = try AidProtocol.makeGenerateGrappaBody(udid: "not-a-udid")
}
let aidGrappaJSON = Data("{\"ret\":true,\"grappaData\":\"AQFk\",\"grappa_session_id\":3986876818}".utf8)
let aidGrappa = try! AidProtocol.parseGenerateGrappaResponse(aidGrappaJSON)
expect(aidGrappa.grappa == Data([0x01, 0x01, 0x64]), "aid grappa base64 decoded")
expect(aidGrappa.sessionID == 3986876818, "aid session id parsed as 64-bit")
expectThrows("aid grappa ret=false throws") {
    _ = try AidProtocol.parseGenerateGrappaResponse(Data("{\"ret\":false,\"msg\":\"bad\"}".utf8))
}
expectThrows("aid grappa invalid base64 throws") {
    _ = try AidProtocol.parseGenerateGrappaResponse(Data("{\"ret\":true,\"grappaData\":\"!!!\",\"grappa_session_id\":1}".utf8))
}
let aidRSBody = try! AidProtocol.makeGenerateRSBody(
    deviceType: 332, keyTypeSupport: 1004, udid: "00008110-000A1C2E0E61801E",
    certificate: Data([1, 2, 3]), readyGrappa: Data([4, 5, 6]),
    rq: Data([7, 8]), rqSig: Data([9]), sessionID: 3986876818, dsid: 0)
let aidRSObject = try! JSONSerialization.jsonObject(with: aidRSBody) as! [String: Any]
expect((aidRSObject["fair_device_type"] as? NSNumber)?.intValue == 332, "aid RS device type")
expect((aidRSObject["KeyTypeSupportVersion"] as? NSNumber)?.intValue == 1004, "aid RS key type support")
expect((aidRSObject["dsid"] as? NSNumber)?.int64Value == 0, "aid RS dsid=0 allowed")
expect(aidRSObject["fair_play_guid"] as? String == "00008110-000A1C2E0E61801E", "aid RS preserves raw GUID")
expect(aidRSObject["grappa"] as? String == Data([4, 5, 6]).base64EncodedString(), "aid RS grappa base64")
let aidRS = try! AidProtocol.parseGenerateRSResponse(
    Data("{\"ret\":true,\"rs_data\":\"AQID\",\"rs_sig_data\":\"BAU=\"}".utf8))
expect(aidRS.rs == Data([1, 2, 3]) && aidRS.rsSig == Data([4, 5]), "aid RS base64 decoded")
expectThrows("aid RS missing sig throws") {
    _ = try AidProtocol.parseGenerateRSResponse(Data("{\"ret\":true,\"rs_data\":\"AQID\"}".utf8))
}

// MARK: - aid IPA metadata DSID

let metaTop = try! PropertyListSerialization.data(fromPropertyList: [
    "DSPersonID": NSNumber(value: 123456789),
    "PurchaserID": NSNumber(value: 987654321),
] as [String: Any], format: .binary, options: 0)
let metaTopResult = AidProtocol.extractDSID(fromITunesMetadata: metaTop)
expect(metaTopResult?.dsid == 123456789 && metaTopResult?.source == "DSPersonID", "aid metadata top-level DSPersonID")
let metaNested = try! PropertyListSerialization.data(fromPropertyList: [
    "com.apple.iTunesStore.downloadInfo": [
        "accountInfo": ["DSPersonID": NSNumber(value: 18337203647)]
    ]
] as [String: Any], format: .binary, options: 0)
let metaNestedResult = AidProtocol.extractDSID(fromITunesMetadata: metaNested)
expect(metaNestedResult?.dsid == 18337203647, "aid metadata nested accountInfo DSPersonID")
expect(AidProtocol.extractDSID(fromITunesMetadata: Data("not a plist".utf8)) == nil,
       "aid metadata garbage rejected")

if failures == 0 {
    print("ALL TESTS PASSED")
    exit(0)
} else {
    print("\(failures) TEST(S) FAILED")
    exit(1)
}
