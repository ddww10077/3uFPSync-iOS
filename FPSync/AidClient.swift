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
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.httpShouldSetCookies = false
        session = URLSession(configuration: config)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    func generateGrappa(udid: String, log: @escaping (String) -> Void) throws -> GrappaResult {
        let body: Data
        do {
            body = try AidProtocol.makeGenerateGrappaBody(udid: udid)
        } catch {
            throw Failure(message: String(format: L("aid 生成 Grappa 失败：%@"), String(error.localizedDescription)))
        }
        log(String(format: L("aid GenerateGrappa POST %@ udid=%@ body=%d 字节"),
                   AidProtocol.generateGrappaPath,
                   String(ThreeUPack.maskedUDID(udid)), Int(body.count)))
        let response = try post(path: AidProtocol.generateGrappaPath, body: body,
                                label: "aid GenerateGrappa", log: log)
        do {
            let result = try AidProtocol.parseGenerateGrappaResponse(response)
            log("aid GenerateGrappa response: ret=true grappa=\(result.grappa.count) bytes session=\(result.sessionID) prefix=\(result.grappa.prefix(2).map { String(format: "%02x", $0) }.joined())")
            return result
        } catch {
            log("aid GenerateGrappa response failed: \(String(data: Data(response.prefix(160)), encoding: .utf8) ?? "")")
            throw Failure(message: String(format: L("aid 生成 Grappa 失败：%@"), String(error.localizedDescription)))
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
            throw Failure(message: String(format: L("aid 生成 afsync.rs 失败：%@"), String(error.localizedDescription)))
        }
        log(String(format: L("aid GenerateRS POST %@ dsid=%lld cert=%d rq=%d rqSig=%d body=%d 字节"),
                   AidProtocol.generateRSPath, dsid, Int(certificate.count),
                   Int(rq.count), Int(rqSig.count), Int(body.count)))
        let response = try post(path: AidProtocol.generateRSPath, body: body,
                                label: "aid GenerateRS", log: log)
        do {
            let result = try AidProtocol.parseGenerateRSResponse(response)
            log("aid GenerateRS response: ret=true rs=\(result.rs.count) bytes rsSig=\(result.rsSig.count) bytes")
            return result
        } catch {
            log("aid GenerateRS response failed: \(String(data: Data(response.prefix(160)), encoding: .utf8) ?? "")")
            throw Failure(message: String(format: L("aid 生成 afsync.rs 失败：%@"), String(error.localizedDescription)))
        }
    }

    // MARK: - HTTP

    private func post(path: String, body: Data, label: String,
                      log: @escaping (String) -> Void) throws -> Data {
        guard let url = URL(string: AidProtocol.baseURLString + path) else {
            throw Failure(message: L("aid 服务器地址无效"))
        }
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("3uFPSync-iOS", forHTTPHeaderField: "User-Agent")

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
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            task.cancel()
            throw Failure(message: String(format: L("%@ 请求超时"), String(label)))
        }
        if let error = box.error {
            throw Failure(message: String(format: L("%@ 网络错误：%@"), String(label),
                                          String(error.localizedDescription)))
        }
        guard let data = box.data else {
            throw Failure(message: String(format: L("aid 响应无效：%@"), String(label)))
        }
        log("\(label) HTTP \(box.status) len=\(data.count) content-type=\(box.contentType ?? "?")")
        guard (200..<300).contains(box.status) else {
            throw Failure(message: String(format: L("aid 请求失败：HTTP %d"), Int(box.status)))
        }
        return data
    }

    private final class ResponseBox {
        var data: Data?
        var error: Error?
        var status = 0
        var contentType: String?
    }
}
