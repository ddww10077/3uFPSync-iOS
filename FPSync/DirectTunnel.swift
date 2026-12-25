import Darwin
import Foundation
import IDevice

struct DirectTunnelHandles {
    let adapter: OpaquePointer
    let handshake: OpaquePointer
    let heartbeat: DirectHeartbeat?
}

struct DirectTunnelError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Builds the same RSD adapter + handshake the existing installer expects, but
/// over a direct lockdown connection instead of `tunnel_create_rppairing` and
/// the loopback VPN.
///
/// The sequence is:
///   1. `idevice_from_fd` → `lockdownd_new` → `lockdownd_start_session` using
///      the classic lockdown record in the imported pairing file.
///   2. Start `com.apple.mobile.heartbeat` and keep answering Marco/Polo.
///   3. Start `com.apple.internal.devicecompute.CoreDeviceProxy`, create its
///      software TCP adapter, connect to the RSD port, and run
///      `rsd_handshake_new`.
///
/// The resulting handles are handed to `InstallEngine+Flow`; all later AFC,
/// ATC and installation_proxy code remains unchanged.
enum DirectTunnel {
    private static let classicKeys: Set<String> = [
        "HostID", "SystemBUID", "HostCertificate", "HostPrivateKey",
        "RootCertificate", "RootPrivateKey", "DeviceCertificate",
        "EscrowBag", "WiFiMACAddress", "UDID"
    ]

    static func open(pairingData: Data,
                     log: @escaping (String) -> Void) throws -> DirectTunnelHandles {
        let classicData = classicPairingData(from: pairingData)
        var pairRecord: OpaquePointer?
        let parseError: UnsafeMutablePointer<IdeviceFfiError>? = classicData.withUnsafeBytes { buffer in
            idevice_pairing_file_from_bytes(buffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                            UInt(classicData.count), &pairRecord)
        }
        if let error = take(parseError, "无法解析传统 lockdown 配对记录") {
            throw error
        }
        guard let pairRecord else {
            throw DirectTunnelError(message: "传统 lockdown 配对记录为空")
        }
        defer { idevice_pairing_file_free(pairRecord) }

        let candidates = DirectLockdownTransport.candidates()
        guard !candidates.isEmpty else {
            throw DirectTunnelError(message: "没有可用的 Wi-Fi 或个人热点地址，无法建立免 VPN 直连")
        }
        log(String(format: LD("直连配对：候选接口 %@"), candidates.map { "\($0.name)(\($0.ip))" }.joined(separator: ", ")))

        var lastFailure: Error?
        for candidate in candidates {
            log(String(format: LD("直连配对：尝试通过 %@（%@）连接 lockdownd"), candidate.name, candidate.ip))
            guard let fd = DirectLockdownTransport.openSocket(from: candidate, log: log) else {
                log(String(format: LD("直连配对：%@ 无法连接 62078"), candidate.name))
                continue
            }
            do {
                let handles = try openOver(candidate: candidate,
                                           lockdownFD: fd,
                                           pairRecord: pairRecord,
                                           log: log)
                log(String(format: LD("直连配对：已通过 %@ 建立 CoreDeviceProxy 隧道"), candidate.name))
                return handles
            } catch {
                lastFailure = error
                log(String(format: LD("直连配对：%@ 失败：%@"), candidate.name, error.localizedDescription))
            }
        }
        if let lastFailure {
            throw DirectTunnelError(message: lastFailure.localizedDescription)
        }
        throw DirectTunnelError(message: "直连配对失败：lockdownd 没有接受任何本机地址")
    }

    private static func classicPairingData(from data: Data) -> Data {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dictionary = plist as? [String: Any] else { return data }
        let filtered = dictionary.filter { classicKeys.contains($0.key) }
        guard filtered.count == classicKeys.count,
              let merged = try? PropertyListSerialization.data(fromPropertyList: filtered,
                                                               format: .xml,
                                                               options: 0) else {
            return data
        }
        return merged
    }

    private static func openOver(candidate: DirectLockdownTransport.Candidate,
                                 lockdownFD: Int32,
                                 pairRecord: OpaquePointer,
                                 log: @escaping (String) -> Void) throws -> DirectTunnelHandles {
        // Keep the descriptors we dialled open until the tunnel is up. idevice
        // works on duplicates, but closing them only after success is safe in
        // either case.
        var openFds = [lockdownFD]
        func closeOpenFds() {
            for fd in openFds { close(fd) }
            openFds.removeAll()
        }

        func idevice(from fd: Int32) throws -> OpaquePointer {
            var device: OpaquePointer?
            var error: UnsafeMutablePointer<IdeviceFfiError>?
            "3uFPSync".withCString { label in
                error = idevice_from_fd(fd, label, &device)
            }
            if let error = take(error, "idevice_from_fd 失败") {
                throw error
            }
            guard let device else {
                throw DirectTunnelError(message: "idevice 句柄为空")
            }
            return device
        }

        var client: OpaquePointer?
        do {
            let device = try idevice(from: lockdownFD)
            if let error = take(lockdownd_new(device, &client), "lockdownd_new 失败") {
                throw error
            }
        } catch {
            closeOpenFds()
            throw error
        }
        guard let client else {
            closeOpenFds()
            throw DirectTunnelError(message: "lockdownd 句柄为空")
        }
        defer { lockdownd_client_free(client) }

        if let error = take(lockdownd_start_session(client, pairRecord),
                            "lockdownd_start_session 失败") {
            closeOpenFds()
            throw error
        }

        func startService(_ name: String) throws -> OpaquePointer {
            var port: UInt16 = 0
            var usesTLS = false
            var startError: UnsafeMutablePointer<IdeviceFfiError>?
            name.withCString { identifier in
                startError = lockdownd_start_service(client, identifier, &port, &usesTLS)
            }
            if let error = take(startError, "lockdownd_start_service(\(name)) 失败") {
                throw error
            }
            log(String(format: LD("直连配对：服务 %@ 端口=%d TLS=%@"), name, Int(port), String(describing: usesTLS)))
            guard let fd = DirectLockdownTransport.openSocket(from: candidate, port: port, log: log) else {
                throw DirectTunnelError(message: "\(name) 无法连接端口 \(port)")
            }
            openFds.append(fd)
            let device = try idevice(from: fd)
            if usesTLS, let error = take(idevice_start_session(device, pairRecord, false),
                                         "\(name) TLS 会话失败") {
                idevice_free(device)
                throw error
            }
            return device
        }

        var heartbeat: DirectHeartbeat?
        do {
            var heartbeatClient: OpaquePointer?
            let heartbeatDevice = try startService("com.apple.mobile.heartbeat")
            if let error = take(heartbeat_new(heartbeatDevice, &heartbeatClient),
                                "heartbeat_new 失败") {
                throw error
            }
            if let heartbeatClient {
                let started = DirectHeartbeat(client: heartbeatClient, log: log)
                let answered = started.waitUntilAnswered(timeout: 5)
                log(String(format: LD("直连配对：heartbeat 已启动 answered=%@"), String(describing: answered)))
                heartbeat = started
            } else {
                log(LD("直连配对：heartbeat 句柄为空，继续尝试 CoreDeviceProxy"))
            }
        } catch {
            log(String(format: LD("直连配对：heartbeat 启动失败（%@），继续尝试 CoreDeviceProxy"), error.localizedDescription))
        }

        func cleanupFailure(_ error: Error) -> Error {
            heartbeat?.stop()
            closeOpenFds()
            return error
        }

        var proxy: OpaquePointer?
        do {
            let proxyDevice = try startService("com.apple.internal.devicecompute.CoreDeviceProxy")
            if let error = take(core_device_proxy_new(proxyDevice, &proxy),
                                "core_device_proxy_new 失败") {
                throw error
            }
        } catch {
            throw cleanupFailure(error)
        }
        guard let proxy else {
            throw cleanupFailure(DirectTunnelError(message: "CoreDeviceProxy 句柄为空"))
        }
        var proxyOwned = true
        defer { if proxyOwned { core_device_proxy_free(proxy) } }

        var rsdPort: UInt16 = 0
        if let error = take(core_device_proxy_get_server_rsd_port(proxy, &rsdPort),
                            "CoreDeviceProxy 未返回 RSD 端口") {
            throw cleanupFailure(error)
        }
        log(String(format: LD("直连配对：CoreDeviceProxy RSD 端口=%d"), Int(rsdPort)))

        var adapter: OpaquePointer?
        proxyOwned = false
        if let error = take(core_device_proxy_create_tcp_adapter(proxy, &adapter),
                            "CoreDeviceProxy 创建 TCP 适配器失败") {
            throw cleanupFailure(error)
        }
        guard let adapter else {
            throw cleanupFailure(DirectTunnelError(message: "CoreDeviceProxy 适配器为空"))
        }
        var adapterOwned = true
        defer { if adapterOwned { adapter_free(adapter) } }

        log(String(format: LD("直连配对：adapter_connect 端口=%d"), Int(rsdPort)))
        var stream: OpaquePointer?
        if let error = take(adapter_connect(adapter, rsdPort, &stream),
                            "RSD adapter_connect 失败") {
            throw cleanupFailure(error)
        }
        guard let stream else {
            throw cleanupFailure(DirectTunnelError(message: "RSD 数据流为空"))
        }

        log(LD("直连配对：开始 rsd_handshake_new"))
        var handshake: OpaquePointer?
        if let error = take(rsd_handshake_new(stream, &handshake),
                            "RSD handshake 失败") {
            throw cleanupFailure(error)
        }
        log(LD("直连配对：rsd_handshake_new 成功"))
        guard let handshake else {
            throw cleanupFailure(DirectTunnelError(message: "RSD handshake 为空"))
        }

        adapterOwned = false
        closeOpenFds()
        return DirectTunnelHandles(adapter: adapter, handshake: handshake, heartbeat: heartbeat)
    }

    private static func take(_ error: UnsafeMutablePointer<IdeviceFfiError>?,
                             _ fallback: String) -> DirectTunnelError? {
        guard let error else { return nil }
        let detail = AfcIO.describe(error)
        idevice_error_free(error)
        return DirectTunnelError(message: detail.isEmpty ? fallback : detail)
    }
}

/// Answers lockdownd's Marco/Polo heartbeat while a CoreDeviceProxy tunnel is
/// open. Without it iOS closes the tunnel (or hangs up on the tunnel request),
/// so this thread stays alive until `stop()` or the connection ends.
final class DirectHeartbeat {
    private let client: OpaquePointer
    private let log: (String) -> Void
    private let condition = NSCondition()
    private var answered = false
    private var stopped = false

    init(client: OpaquePointer, log: @escaping (String) -> Void) {
        self.client = client
        self.log = log
        let thread = Thread { [self] in run() }
        thread.name = "fpsync.direct-heartbeat"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    var isAnswering: Bool {
        condition.lock()
        defer { condition.unlock() }
        return answered && !stopped
    }

    func waitUntilAnswered(timeout: TimeInterval) -> Bool {
        let deadline = Date(timeIntervalSinceNow: timeout)
        condition.lock()
        defer { condition.unlock() }
        while !answered, !stopped {
            if !condition.wait(until: deadline) { break }
        }
        return answered
    }

    func stop() {
        condition.lock()
        stopped = true
        condition.broadcast()
        condition.unlock()
    }

    private var isStopped: Bool {
        condition.lock()
        defer { condition.unlock() }
        return stopped
    }

    private func run() {
        defer {
            heartbeat_client_free(client)
            condition.lock()
            stopped = true
            condition.broadcast()
            condition.unlock()
        }
        var wait: UInt64 = 15
        while !isStopped {
            var interval: UInt64 = 0
            let error = heartbeat_get_marco(client, wait, &interval)
            if let error {
                let code = error.pointee.code
                let detail = AfcIO.describe(error)
                idevice_error_free(error)
                if isStopped { return }
                // idevice's Heartbeat error (code 100) covers a late Marco and
                // the device going to sleep; both are non-fatal here.
                if code == 100 {
                    usleep(500_000)
                    continue
                }
                log(String(format: LD("直连配对 heartbeat 结束：%@"), detail))
                return
            }
            if isStopped { return }
            if let error = heartbeat_send_polo(client) {
                let detail = AfcIO.describe(error)
                idevice_error_free(error)
                log(String(format: LD("直连配对 heartbeat 回复失败：%@"), detail))
                return
            }
            wait = interval + 5
            condition.lock()
            answered = true
            condition.broadcast()
            condition.unlock()
        }
    }

    deinit {
        stop()
    }
}
