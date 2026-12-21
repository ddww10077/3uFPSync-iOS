import Darwin
import Foundation
import IDevice

// ATC (AirTraffic sync) wire protocol.
//
// Framing is a 4-byte *little-endian* length followed by a binary plist
// (`{Command, Session, Params}`). The device pushes its startup sequence
// (Capabilities → InstalledAssets → AssetMetrics → SyncAllowed) on check-in;
// after `RequestingSync` (session 1) it answers `ReadyForSync` with
// `Params.DeviceInfo.Grappa`. `Ping` must be answered with `Pong`.
//
// The same framing runs over two transports: the RSD shim stream
// (`com.apple.atc.shim.remote`, through the userspace TCP adapter) and a plain
// TCP socket for legacy non-SSL ATC ports.

/// One framed ATC connection. Reads are buffered so a chunk may hold several
/// frames or half a frame.
final class AtcConnection {
    private final class CloseState {
        private let lock = NSLock()
        private var closed = false
        func markClosed() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if closed { return false }
            closed = true
            return true
        }
        var isClosed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return closed
        }
    }

    private let readChunk: () -> Data?
    private let writeChunk: (Data) -> String?
    private let closeTransport: () -> Void
    private let closeState: CloseState
    private let log: (String) -> Void
    private var pending = Data()

    /// RSD adapter stream (from `adapter_connect`).
    ///
    /// FFI quirk in the vendored idevice build: `adapter_connect` hands back a
    /// `ReadWriteOpaque` (a boxed trait object holding the real `StreamHandle`),
    /// while `adapter_recv` / `adapter_send` reinterpret their pointer argument
    /// as `AdapterStreamHandle` (`StreamHandle` directly). Passing the outer
    /// pointer therefore reads the trait-object header as a `StreamHandle` and
    /// crashes (SIGBUS / poisoned Mutex). The first word of `ReadWriteOpaque` is
    /// the inner `StreamHandle` pointer, so unwrap it once for all I/O; keep the
    /// outer pointer for `idevice_stream_free`.
    init(adapterStream: OpaquePointer, log: @escaping (String) -> Void) {
        self.log = log
        let state = CloseState()
        self.closeState = state
        let innerHandle = AtcConnection.innerStreamHandle(adapterStream)
        if innerHandle == nil {
            log(L("ATC adapter 流句柄解包失败（ReadWriteOpaque 为空）"))
        }
        self.readChunk = {
            guard let innerHandle else { return nil }
            var buffer = [UInt8](repeating: 0, count: 4096)
            var received: UInt = 0
            let err = adapter_recv(innerHandle, &buffer, &received, UInt(buffer.count))
            if let err {
                let detail = AtcConnection.describe(err)
                idevice_error_free(err)
                if !state.isClosed {
                    log(String(format: L("ATC adapter_recv 失败：%@"), String(detail)))
                }
                return nil
            }
            if received == 0 { return nil }
            return Data(buffer[0..<Int(received)])
        }
        self.writeChunk = { data in
            guard let innerHandle else { return L("adapter 流句柄为空") }
            if state.isClosed { return L("连接已关闭") }
            let bytes = [UInt8](data)
            let err = bytes.withUnsafeBufferPointer { buf in
                adapter_send(innerHandle, buf.baseAddress, UInt(buf.count))
            }
            if let err {
                let detail = AtcConnection.describe(err)
                idevice_error_free(err)
                return detail
            }
            return nil
        }
        self.closeTransport = {
            guard let innerHandle else { return }
            if let err = adapter_stream_close(innerHandle) {
                idevice_error_free(err)
            }
        }
    }

    /// Plain TCP socket (legacy pairing, non-SSL ATC). The socket should
    /// already have SO_RCVTIMEO / SO_SNDTIMEO set.
    init(socket: Int32, log: @escaping (String) -> Void) {
        self.log = log
        let state = CloseState()
        self.closeState = state
        self.readChunk = {
            var buffer = [UInt8](repeating: 0, count: 4096)
            let n = recv(socket, &buffer, buffer.count, 0)
            if n <= 0 { return nil }
            return Data(buffer[0..<n])
        }
        self.writeChunk = { data in
            if state.isClosed { return L("连接已关闭") }
            let bytes = [UInt8](data)
            var sent = 0
            while sent < bytes.count {
                let n = bytes.withUnsafeBufferPointer { buf -> Int in
                    Darwin.send(socket, buf.baseAddress! + sent, bytes.count - sent, 0)
                }
                if n <= 0 { return String(format: L("socket send 失败（errno %d）"), Int(errno)) }
                sent += n
            }
            return nil
        }
        self.closeTransport = {
            shutdown(socket, SHUT_RDWR)
        }
    }

    /// `ReadWriteOpaque` is `{ Option<Box<dyn ReadWrite>> }` (fat pointer); the
    /// data pointer at offset 0 is the heap `StreamHandle` that the adapter I/O
    /// functions expect.
    private static func innerStreamHandle(_ opaque: OpaquePointer) -> OpaquePointer? {
        guard let raw = UnsafeMutableRawPointer(bitPattern: UInt(bitPattern: opaque)) else {
            return nil
        }
        let inner = raw.assumingMemoryBound(to: UnsafeMutableRawPointer?.self).pointee
        guard let inner else { return nil }
        return OpaquePointer(inner)
    }

    /// True once the watchdog forced the transport closed (timeout / cancel).
    var wasForceClosed: Bool { closeState.isClosed }

    /// Close the underlying transport from the watchdog thread so a blocking
    /// read returns. Safe to call more than once.
    func forceClose() {
        guard closeState.markClosed() else { return }
        log(L("ATC 强制关闭连接（超时或取消）"))
        closeTransport()
    }

    /// Next plist frame, or nil when the peer closes / the read is interrupted.
    func nextFrame() -> [String: Any]? {
        while true {
            switch AtcFraming.extract(from: &pending) {
            case .frame(let dict):
                return dict
            case .invalid(let reason):
                log(String(format: L("ATC 帧错误：%@"), String(reason)))
                return nil
            case .needMore:
                break
            }
            guard let chunk = readChunk(), !chunk.isEmpty else { return nil }
            pending.append(chunk)
        }
    }

    enum BigEndianReadResult {
        case frame([String: Any])
        case failure(String)
    }

    /// Send a plist with the RSD shim framing: 4-byte big-endian length + XML plist.
    func sendBigEndianPlist(_ message: [String: Any]) -> String? {
        let body: Data
        do {
            body = try PropertyListSerialization.data(
                fromPropertyList: message, format: .xml, options: 0)
        } catch {
            return String(format: L("编码 RSD plist 失败：%@"), String(error.localizedDescription))
        }
        var frame = Data()
        let count = body.count
        frame.append(UInt8(truncatingIfNeeded: count >> 24))
        frame.append(UInt8(truncatingIfNeeded: count >> 16))
        frame.append(UInt8(truncatingIfNeeded: count >> 8))
        frame.append(UInt8(truncatingIfNeeded: count))
        frame.append(body)
        return writeChunk(frame)
    }

    /// Read a plist with the RSD shim framing (4-byte big-endian length + plist).
    /// Keeps any leftover bytes in `pending` for the following ATC frames.
    func nextBigEndianFrame() -> BigEndianReadResult {
        while true {
            if pending.count >= 4 {
                let base = pending.startIndex
                let length = (UInt32(pending[base]) << 24)
                    | (UInt32(pending[base + 1]) << 16)
                    | (UInt32(pending[base + 2]) << 8)
                    | UInt32(pending[base + 3])
                if length == 0 || length > 16 * 1024 * 1024 {
                    return .failure(String(format: L("RSD 帧长度异常：%d"), Int(length)))
                }
                if pending.count >= 4 + Int(length) {
                    let start = pending.startIndex
                    let body = pending.subdata(in: (start + 4)..<(start + 4 + Int(length)))
                    pending.removeFirst(4 + Int(length))
                    do {
                        let plist = try PropertyListSerialization.propertyList(
                            from: body, options: [], format: nil)
                        if let dict = plist as? [String: Any] { return .frame(dict) }
                        return .failure(L("RSD 回复不是字典 plist"))
                    } catch {
                        return .failure(String(format: L("RSD plist 解析失败：%@"), String(error.localizedDescription)))
                    }
                }
            }
            guard let chunk = readChunk(), !chunk.isEmpty else {
                return .failure(L("读取 RSD 回复失败（连接关闭或超时）"))
            }
            pending.append(chunk)
        }
    }

    /// Send one ATC message. Returns nil on success, an error description otherwise.
    func send(command: String, session: Int, params: [String: Any]?) -> String? {
        let frame: Data
        do {
            frame = try AtcFraming.encode(command: command, session: session, params: params)
        } catch {
            return String(format: L("编码 ATC plist 失败：%@"), String(error.localizedDescription))
        }
        log(String(format: L("ATC → %@ session=%d %d 字节"), String(command), Int(session), Int(frame.count - 4)))
        return writeChunk(frame)
    }

    static func describe(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> String {
        let code = err.pointee.code
        if let message = err.pointee.message {
            return "code=\(code) \(String(cString: message))"
        }
        return "code=\(code)"
    }
}

/// Background watchdog for a blocking connection read. Closes the transport
/// on timeout or cancel. `stop()` waits for the thread to exit, so callers can
/// safely free the underlying stream afterwards.
final class ConnectionWatchdog {
    private let connection: AtcConnection
    private let cancelToken: CancelToken
    private let deadline: TimeInterval
    private let group = DispatchGroup()
    private let lock = NSLock()
    private var stopped = false

    init(connection: AtcConnection, cancelToken: CancelToken, deadline: TimeInterval) {
        self.connection = connection
        self.cancelToken = cancelToken
        self.deadline = deadline
        group.enter()
        let group = self.group
        DispatchQueue.global(qos: .utility).async { [weak self] in
            defer { group.leave() }
            while true {
                guard let self else { return }
                self.lock.lock()
                let isStopped = self.stopped
                self.lock.unlock()
                if isStopped { return }
                if self.cancelToken.isCancelled
                    || ProcessInfo.processInfo.systemUptime >= self.deadline {
                    self.connection.forceClose()
                    return
                }
                usleep(100_000)
            }
        }
    }

    /// Stop watching and block until the watchdog thread has exited.
    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        group.wait()
    }
}

enum AtcHandshake {
    struct Outcome {
        let readyGrappa: Data?
    }

    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// Read startup messages, send `RequestingSync`, wait for `ReadyForSync`.
    /// Never sends `FinishedSyncingMetadata` and never writes anything.
    ///
    /// `adapter_recv` has no timeout of its own, so a watchdog closes the
    /// transport when `timeout` elapses or `shouldCancel` turns true; the
    /// blocked read then returns and this function reports the failure.
    static func run(connection: AtcConnection, grappa: Data,
                    timeout: TimeInterval = 30,
                    cancelToken: CancelToken,
                    rsdCheckinLabel: String? = nil,
                    log: @escaping (String) -> Void) -> Result<Outcome, Failure> {
        // Use the monotonic uptime clock instead of Foundation.Date:
        // the Date >= Date overlay symbol was left unbound in the signed
        // binary and calling it jumped to address 0.
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        let watchdog = ConnectionWatchdog(connection: connection, cancelToken: cancelToken,
                                          deadline: deadline)
        defer { watchdog.stop() }

        // 0. RSD shim services require RSDCheckin before they speak the
        // service protocol (4-byte big-endian length + XML plist).
        if let label = rsdCheckinLabel {
            let checkin = performRSDCheckin(connection: connection, label: label,
                                            cancelToken: cancelToken, deadline: deadline,
                                            timeout: timeout, log: log)
            if case .failure(let failure) = checkin {
                return .failure(failure)
            }
        }

        // 1. Startup pump. The last message of the check-in burst is SyncAllowed.
        var sawAllowed = false
        for index in 0..<8 {
            if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline, connection: connection, timeout: timeout) { return .failure(failure) }
            guard let message = connection.nextFrame() else {
                if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline, connection: connection, timeout: timeout) { return .failure(failure) }
                log(String(format: L("ATC 启动消息：没有更多数据（第 %d 条后停止）"), Int(index)))
                break
            }
            let command = message["Command"] as? String ?? L("(无 Command)")
            log("ATC ← startup[\(index)] \(summary(message))")
            if command == "Ping" {
                replyPong(connection, to: message, log: log)
                continue
            }
            if command == "Capabilities" {
                if let info = (message["Params"] as? [String: Any])?["GrappaSupportInfo"] {
                    log("ATC Capabilities.GrappaSupportInfo=\(info)")
                }
            }
            if command == "SyncAllowed" {
                sawAllowed = true
                break
            }
        }
        log(String(format: L("ATC 启动序列完成 sawSyncAllowed=%@"), String(sawAllowed)))

        if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline, connection: connection, timeout: timeout) { return .failure(failure) }

        // 2. RequestingSync (session 1, keybag-only, step-2 Grappa in HostInfo).
        let params: [String: Any] = [
            "HostInfo": [
                "SyncHostName": "pc",
                "SyncedDataclasses": [String](),
                "Version": "12.6.0.100",
                "Grappa": grappa,
                "LibraryID": "5AC547BA5322B210",
            ],
            "Dataclasses": ["Keybag"],
            "DataclassAnchors": [String: Any](),
        ]
        if let error = connection.send(command: "RequestingSync", session: 1, params: params) {
            return .failure(Failure(message: String(format: L("发送 RequestingSync 失败：%@"), String(describing: error))))
        }

        // 3. Wait for ReadyForSync, answering keepalive pings on the way.
        for index in 0..<12 {
            if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline, connection: connection, timeout: timeout) { return .failure(failure) }
            guard let message = connection.nextFrame() else {
                if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline, connection: connection, timeout: timeout) { return .failure(failure) }
                log(L("ATC：等待 ReadyForSync 时没有更多数据"))
                break
            }
            let command = message["Command"] as? String ?? L("(无 Command)")
            log("ATC ← sync[\(index)] \(summary(message))")
            if command == "Ping" {
                replyPong(connection, to: message, log: log)
                continue
            }
            if command == "SyncFailed" {
                let code = errorCode(from: message).map { "\($0)" } ?? "nil"
                return .failure(Failure(message: String(format: L("ATC 返回 SyncFailed（ErrorCode %@）"), code)))
            }
            if command == "SyncFinished" {
                return .failure(Failure(message: L("ATC 返回 SyncFinished，没有进入 ReadyForSync")))
            }
            if command == "ReadyForSync" {
                let params = message["Params"] as? [String: Any]
                let info = params?["DeviceInfo"] as? [String: Any]
                log("ReadyForSync Params keys=\(params?.keys.sorted() ?? [])")
                log("ReadyForSync DeviceInfo keys=\(info?.keys.sorted() ?? [])")
                log("ReadyForSync DataclassAnchors=\(params?["DataclassAnchors"].map { "\($0)" } ?? "[:]")")
                let readyGrappa = info?["Grappa"] as? Data
                if let readyGrappa {
                    log(String(format: L("ReadyForSync DeviceInfo.Grappa=%d 字节 %@"), Int(readyGrappa.count), String(hexPrefix(readyGrappa))))
                } else {
                    log(L("ReadyForSync 里没有 DeviceInfo.Grappa"))
                }
                return .success(Outcome(readyGrappa: readyGrappa))
            }
        }
        return .failure(Failure(message: L("已发送 RequestingSync，但没等到 ReadyForSync")))
    }

    /// Send `FinishedSyncingMetadata` and wait briefly for `SyncFinished`.
    /// The caller may close the ATC stream afterwards.
    static func finishSync(connection: AtcConnection, cancelToken: CancelToken,
                           timeout: TimeInterval = 15,
                           syncTypes: [String: Int] = ["VoiceMemo": 1, "Ringtone": 1, "Media": 1],
                           dataclassAnchors: [String: String] = ["Data": "0", "Book": "0", "Media": "0"],
                           log: @escaping (String) -> Void) -> Result<Void, Failure> {
        let params: [String: Any] = [
            "SyncTypes": syncTypes,
            "DataclassAnchors": dataclassAnchors,
        ]
        if let error = connection.send(command: "FinishedSyncingMetadata", session: 1, params: params) {
            return .failure(Failure(message: String(format: L("发送 FinishedSyncingMetadata 失败：%@"), String(describing: error))))
        }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        let watchdog = ConnectionWatchdog(connection: connection, cancelToken: cancelToken,
                                          deadline: deadline)
        defer { watchdog.stop() }
        var sawSyncFinished = false
        for index in 0..<5 {
            if cancelToken.isCancelled {
                return .failure(Failure(message: L("已取消")))
            }
            guard let message = connection.nextFrame() else {
                if cancelToken.isCancelled {
                    return .failure(Failure(message: L("已取消")))
                }
                if connection.wasForceClosed
                    || ProcessInfo.processInfo.systemUptime >= deadline {
                    return .failure(Failure(message: String(format: L("等待 SyncFinished 超时（%d 秒）"), Int(timeout))))
                }
                break
            }
            log("ATC ← finish[\(index)] \(summary(message))")
            if message["Command"] as? String == "SyncFinished" {
                sawSyncFinished = true
                break
            }
        }
        if !sawSyncFinished {
            log(L("ATC 未返回 SyncFinished（连接已关闭或达到读取上限），按已完成处理"))
        }
        return .success(())
    }

    /// RSDCheckin handshake for any RSD shim service connection.
    static func performRSDCheckin(connection: AtcConnection, label: String,
                                  cancelToken: CancelToken, timeout: TimeInterval = 15,
                                  log: @escaping (String) -> Void) -> Result<Void, Failure> {
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        return performRSDCheckin(connection: connection, label: label,
                                 cancelToken: cancelToken, deadline: deadline,
                                 timeout: timeout, log: log)
    }

    static func performRSDCheckin(connection: AtcConnection, label: String,
                                  cancelToken: CancelToken, deadline: TimeInterval,
                                  timeout: TimeInterval,
                                  log: @escaping (String) -> Void) -> Result<Void, Failure> {
        log("RSDCheckin → \(label)")
        let request: [String: Any] = [
            "Label": label,
            "ProtocolVersion": "2",
            "Request": "RSDCheckin",
        ]
        if let error = connection.sendBigEndianPlist(request) {
            return .failure(Failure(message: String(format: L("发送 RSDCheckin 失败：%@"), String(describing: error))))
        }
        switch readCheckinReply(connection: connection, cancelToken: cancelToken,
                                deadline: deadline, timeout: timeout) {
        case .failure(let failure):
            return .failure(failure)
        case .success(let reply):
            if let request = reply["Request"] as? String, request != "RSDCheckin" {
                return .failure(Failure(message: String(format: L("RSDCheckin 回复异常：Request=%@"), String(request))))
            }
        }
        switch readCheckinReply(connection: connection, cancelToken: cancelToken,
                                deadline: deadline, timeout: timeout) {
        case .failure(let failure):
            return .failure(failure)
        case .success(let reply):
            if let request = reply["Request"] as? String, request != "StartService" {
                return .failure(Failure(message: String(format: L("RSD 服务启动回复异常：Request=%@"), String(request))))
            }
        }
        log(L("RSDCheckin 完成"))
        return .success(())
    }

    private static func readCheckinReply(connection: AtcConnection, cancelToken: CancelToken,
                                        deadline: TimeInterval, timeout: TimeInterval)
        -> Result<[String: Any], Failure> {
        if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline,
                                      connection: connection, timeout: timeout) {
            return .failure(failure)
        }
        switch connection.nextBigEndianFrame() {
        case .failure(let message):
            if let failure = abortFailure(cancelToken: cancelToken, deadline: deadline,
                                          connection: connection, timeout: timeout) {
                return .failure(failure)
            }
            return .failure(Failure(message: String(format: L("RSDCheckin 失败：%@"), String(message))))
        case .frame(let reply):
            if let error = reply["Error"] {
                return .failure(Failure(message: String(format: L("RSDCheckin 返回错误：%@"), String(describing: error))))
            }
            return .success(reply)
        }
    }

    private static func abortFailure(cancelToken: CancelToken, deadline: TimeInterval,
                                     connection: AtcConnection, timeout: TimeInterval) -> Failure? {
        if cancelToken.isCancelled { return Failure(message: L("已取消")) }
        if ProcessInfo.processInfo.systemUptime >= deadline || connection.wasForceClosed {
            return Failure(message: String(format: L("ATC 握手超时（%d 秒）"), Int(timeout)))
        }
        return nil
    }

    private static func replyPong(_ connection: AtcConnection, to message: [String: Any],
                                  log: @escaping (String) -> Void) {
        let session = (message["Session"] as? Int) ?? 1
        if let error = connection.send(command: "Pong", session: session, params: nil) {
            log(String(format: L("ATC 回 Pong 失败：%@"), String(describing: error)))
        }
    }

    private static func summary(_ message: [String: Any]) -> String {
        let command = message["Command"] as? String ?? L("(无 Command)")
        let session = message["Session"].map { "\($0)" } ?? "nil"
        var extra: [String] = []
        if let id = message["Id"] { extra.append("Id=\(id)") }
        if let type = message["Type"] { extra.append("Type=\(type)") }
        if let params = message["Params"] as? [String: Any], !params.isEmpty {
            extra.append("Params=[\(params.keys.sorted().joined(separator: ","))]")
        }
        return "Command=\(command) Session=\(session)"
            + (extra.isEmpty ? "" : " " + extra.joined(separator: " "))
    }

    private static func errorCode(from message: [String: Any]) -> Any? {
        if let params = message["Params"] as? [String: Any], let code = params["ErrorCode"] {
            return code
        }
        return message["ErrorCode"]
    }

    static func hexPrefix(_ data: Data, _ count: Int = 16) -> String {
        data.prefix(count).map { String(format: "%02x", $0) }.joined()
    }
}
