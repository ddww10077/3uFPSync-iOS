import Foundation

/// Experimental replacement for `ThreeUClient`, talking to `aid.aidserv.cn`
/// using the same AirFair sync slots. The rest of the install flow (ATC,
/// `afsync.rq`, `afsync.rs`, FinishedSyncingMetadata) is unchanged.
final class AidClient {
    typealias GrappaResult = AidProtocol.GrappaResult
    typealias Step3Result = AidProtocol.Step3Result
    typealias Failure = AidProtocol.Failure

    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5
        config.timeoutIntervalForResource = 15
        config.httpShouldSetCookies = false
        config.waitsForConnectivity = false
        session = URLSession(configuration: config)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }


    /// Read iTunesMetadata.plist from an IPA and extract its account DSID.
    static func readDSIDFromIPA(_ url: URL) -> (dsid: Int64, source: String)? {
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: url)
        } catch {
            return nil
        }
        defer { archive.close() }
        guard let index = archive.entries.firstIndex(where: {
            $0.nameString == "iTunesMetadata.plist"
        }) else { return nil }
        guard let data = try? archive.readEntryPayload(index: index, maxBytes: 8 * 1024 * 1024) else {
            return nil
        }
        return AidProtocol.extractDSID(fromITunesMetadata: data)
    }

    func generateGrappa(udid: String, log: @escaping (String) -> Void) throws -> GrappaResult {
        let body: Data
        do {
            body = try AidProtocol.makeGenerateGrappaBody(udid: udid)
        } catch {
            let detail = (error as? AidProtocol.Failure)?.message ?? error.localizedDescription
            log("aid GenerateGrappa request invalid: \(detail) udid=\(ThreeUPack.maskedUDID(udid))")
            throw Failure(message: L("aid 请求参数无效"), kind: .invalidInput)
        }
        log(String(format: L("aid GenerateGrappa POST %@ udid=%@ body=%d 字节"),
                   AidProtocol.generateGrappaPath,
                   String(ThreeUPack.maskedUDID(udid)), Int(body.count)))
        let response = try post(path: AidProtocol.generateGrappaPath, body: body,
                                label: "aid GenerateGrappa", log: log)
        do {
            let result = try AidProtocol.parseGenerateGrappaResponse(response)
            let prefix = result.grappa.prefix(2).map { String(format: "%02x", $0) }.joined()
            log("aid GenerateGrappa response: ret=true grappa=\(result.grappa.count) bytes session=\(result.sessionID) prefix=\(prefix)")
            return result
        } catch {
            let failure = error as? AidProtocol.Failure
            let detail = failure?.message ?? error.localizedDescription
            log("aid GenerateGrappa response failed: \(detail) \(Self.summary(response))")
            throw Failure(message: Self.localizedMessage(for: failure), kind: failure?.kind ?? .invalidResponse)
        }
    }

    func generateRS(deviceType: UInt32,
                    keyTypeSupport: UInt32,
                    udid: String,
                    certificate: Data,
                    readyGrappa: Data,
                    rq: Data,
                    rqSig: Data,
                    sessionID: Int64,
                    dsid: Int64,
                    log: @escaping (String) -> Void) throws -> Step3Result {
        log(String(format: L("aid GenerateRS POST %@ dsid=%lld cert=%d readyGrappa=%d rq=%d rqSig=%d"),
                   AidProtocol.generateRSPath, dsid, Int(certificate.count),
                   Int(readyGrappa.count), Int(rq.count), Int(rqSig.count)))
        log("aid GenerateRS session=\(sessionID) guid=\(ThreeUPack.maskedUDID(udid)) guidLength=\(udid.count)")
        let body: Data
        do {
            body = try AidProtocol.makeGenerateRSBody(
                deviceType: deviceType,
                keyTypeSupport: keyTypeSupport,
                udid: udid,
                certificate: certificate,
                readyGrappa: readyGrappa,
                rq: rq,
                rqSig: rqSig,
                sessionID: sessionID,
                dsid: dsid)
        } catch {
            let detail = (error as? AidProtocol.Failure)?.message ?? error.localizedDescription
            log("aid GenerateRS request invalid: \(detail) session=\(sessionID) dsid=\(dsid) udid=\(ThreeUPack.maskedUDID(udid))")
            throw Failure(message: L("aid 请求参数无效"), kind: .invalidInput)
        }
        let response = try post(path: AidProtocol.generateRSPath, body: body,
                                label: "aid GenerateRS", log: log)
        do {
            let result = try AidProtocol.parseGenerateRSResponse(response)
            log("aid GenerateRS response: ret=true rs=\(result.rs.count) bytes rsSig=\(result.rsSig.count) bytes")
            return result
        } catch {
            let failure = error as? AidProtocol.Failure
            let detail = failure?.message ?? error.localizedDescription
            log("aid GenerateRS response failed: \(detail) \(Self.summary(response))")
            throw Failure(message: Self.localizedMessage(for: failure), kind: failure?.kind ?? .invalidResponse)
        }
    }

    // MARK: - HTTP

    private func post(path: String, body: Data, label: String,
                      log: @escaping (String) -> Void) throws -> Data {
        guard let url = URL(string: AidProtocol.baseURLString + path) else {
            log("\(label) invalid URL: \(AidProtocol.baseURLString + path)")
            throw Failure(message: L("aid 服务器地址无效"), kind: .invalidInput)
        }
        var request = URLRequest(url: url, timeoutInterval: 5)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("3uFPSync-iOS", forHTTPHeaderField: "User-Agent")

        let started = ProcessInfo.processInfo.systemUptime
        let semaphore = DispatchSemaphore(value: 0)
        let box = ResponseBox()
        let task = session.dataTask(with: request) { data, response, error in
            box.data = data
            box.error = error
            if let http = response as? HTTPURLResponse {
                box.status = http.statusCode
                box.contentType = http.value(forHTTPHeaderField: "Content-Type")
            }
            semaphore.signal()
        }
        task.resume()
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            task.cancel()
            log("\(label) timed out after \(Self.elapsedMilliseconds(since: started)) ms")
            throw Failure(message: String(format: L("%@ 请求超时"), String(label)))
        }
        let elapsed = Self.elapsedMilliseconds(since: started)
        if let error = box.error {
            let ns = error as NSError
            log("\(label) network error domain=\(ns.domain) code=\(ns.code) elapsed=\(elapsed) ms")
            throw Failure(message: String(format: L("%@ 网络错误：%@"), String(label),
                                          String(error.localizedDescription)))
        }
        guard let data = box.data else {
            log("\(label) empty response elapsed=\(elapsed) ms")
            throw Failure(message: String(format: L("aid 响应无效：%@"), String(label)))
        }
        log("\(label) HTTP \(box.status) len=\(data.count) content-type=\(box.contentType ?? "?") elapsed=\(elapsed) ms")
        guard (200..<300).contains(box.status) else {
            log("\(label) HTTP \(box.status) failure \(Self.summary(data))")
            throw Failure(message: String(format: L("aid 请求失败：HTTP %d"), Int(box.status)),
                          kind: .serverRejected)
        }
        return data
    }

    // MARK: - Helpers

    private static func elapsedMilliseconds(since start: TimeInterval) -> Int {
        Int(max(0, ProcessInfo.processInfo.systemUptime - start) * 1000)
    }

    /// Log only safe response metadata, never the base64 grappa/rs payload.
    private static func summary(_ data: Data) -> String {
        if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            var parts = ["len=\(data.count)"]
            if let ret = object["ret"] { parts.append("ret=\(ret)") }
            for key in ["msg", "message", "error"] {
                if let text = object[key] as? String, !text.isEmpty {
                    let clipped = text.count > 160 ? String(text.prefix(160)) + "…" : text
                    parts.append("\(key)=\(clipped)")
                }
            }
            return parts.joined(separator: " ")
        }
        return "len=\(data.count)"
    }

    private static func localizedMessage(for failure: AidProtocol.Failure?) -> String {
        switch failure?.kind {
        case .serverRejected:
            return L("aid 服务器拒绝请求")
        case .invalidInput:
            return L("aid 请求参数无效")
        case .invalidResponse, .none:
            return L("aid 响应无效")
        }
    }

    private final class ResponseBox {
        var data: Data?
        var error: Error?
        var status = 0
        var contentType: String?
    }
}
