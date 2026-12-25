import Darwin
import Foundation
import NetworkExtension
import SwiftUI

/// Drives the embedded loopback tunnel (`FPSyncTunnel.appex`).
///
/// The extension reflects 10.7.0.1 back to this device, so the probe's
/// lockdown/ATC steps can run without LocalDevVPN or any other external
/// loopback app. Saving the VPN configuration makes iOS ask for permission the
/// first time; signing must include the Network Extension entitlement.
@MainActor
final class LoopbackTunnel: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var lastError: String?
    /// True when 10.7.0.1:remotePairingPort actually accepts a TCP connection,
    /// no matter whether the tunnel is the built-in extension or an external
    /// loopback app (LocalDevVPN, StikDebug, ...).
    @Published private(set) var tunnelReachable = false
    @Published private(set) var isProbing = false

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var monitorTimer: Timer?
    private var probeGeneration = 0

    var isAvailable: Bool { extensionBundleURL != nil }
    var isConnected: Bool { status == .connected }
    var isBusy: Bool {
        status == .connecting || status == .reasserting || status == .disconnecting
    }
    var isOn: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }
    var isTunnelConnected: Bool { tunnelReachable }

    var tunnelStatusTitle: String {
        if isTunnelConnected { return L("隧道已连接") }
        return L("隧道未连接")
    }

    var tunnelStatusSymbol: String {
        if isTunnelConnected { return "checkmark.circle.fill" }
        return "circle"
    }

    var tunnelStatusTint: Color {
        isTunnelConnected ? Theme.accent : Color.secondary
    }

    var statusTitle: String {
        switch status {
        case .connected: return L("已连接")
        case .connecting: return L("正在连接")
        case .reasserting: return L("正在重连")
        case .disconnecting: return L("正在断开")
        case .disconnected: return L("未开启")
        case .invalid: return isAvailable ? L("未配置") : L("没有扩展")
        @unknown default: return L("未知")
        }
    }

    var statusSymbol: String {
        switch status {
        case .connected: return "checkmark.circle.fill"
        case .connecting, .reasserting: return "arrow.triangle.2.circlepath"
        case .disconnecting: return "minus.circle"
        case .disconnected: return "circle"
        case .invalid: return "exclamationmark.circle"
        @unknown default: return "circle"
        }
    }

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            Task { @MainActor in
                guard let self else { return }
                if let connection = note.object as? NEVPNConnection,
                   let manager = self.manager,
                   connection !== manager.connection {
                    return
                }
                self.status = self.manager?.connection.status ?? .invalid
                self.probeTunnel()
            }
        }
    }

    deinit {
        monitorTimer?.invalidate()
    }

    /// Starts periodic tunnel probing. Safe to call repeatedly.
    func startMonitoring() {
        refresh()
        probeTunnel()
        guard monitorTimer == nil else { return }
        let timer = Timer(timeInterval: 2.5, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.probeTunnel() }
        }
        RunLoop.main.add(timer, forMode: .common)
        monitorTimer = timer
    }

    /// Probes the peer address (default 10.7.0.1:49152) to detect any tunnel,
    /// including external loopback apps that this app does not own.
    func probeTunnel() {
        let defaults = UserDefaults.standard
        let rawIP = (defaults.string(forKey: "peerIP") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let host = rawIP.isEmpty ? TunnelConstants.defaultPeerIP.replacingOccurrences(of: "/32", with: "") : rawIP
        let rawPort = (defaults.string(forKey: "remotePairingPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let configuredPort = UInt16(rawPort) ?? 49152
        let discovered = UInt16(defaults.integer(forKey: "effectiveRemotePairingPort"))
        let port = discovered > 0 ? discovered : configuredPort
        probeGeneration += 1
        let generation = probeGeneration
        isProbing = true
        Task.detached(priority: .utility) { [weak self] in
            let reachable = Self.tcpReachable(host: host, port: port, timeout: 0.7)
            await MainActor.run { [weak self] in
                guard let self, self.probeGeneration == generation else { return }
                self.isProbing = false
                self.tunnelReachable = reachable
            }
        }
    }

    nonisolated private static func tcpReachable(host: String, port: UInt16, timeout: TimeInterval) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return false }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let result = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let timeoutMilliseconds = Int32(max(1, timeout * 1000))
        let selected = poll(&descriptor, 1, timeoutMilliseconds)
        guard selected > 0 else { return false }
        var soError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length)
        return soError == 0
    }

    private var extensionBundleURL: URL? {
        let url = Bundle.main.builtInPlugInsURL?
            .appendingPathComponent(TunnelConstants.extensionBundleName)
        guard let url, FileManager.default.fileExists(atPath: url.path) else { return nil }
        return url
    }

    private var providerBundleID: String {
        if let url = extensionBundleURL, let bundle = Bundle(url: url),
           let identifier = bundle.bundleIdentifier {
            return identifier
        }
        return TunnelConstants.providerBundleID
    }

    /// Pick up an existing VPN configuration without creating one.
    func refresh() {
        guard isAvailable else {
            status = .invalid
            return
        }
        Task { @MainActor in
            do {
                let all = try await NETunnelProviderManager.loadAllFromPreferences()
                let id = providerBundleID
                guard let found = all.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
                }) else {
                    manager = nil
                    status = .invalid
                    return
                }
                manager = found
                status = found.connection.status
            } catch {
                lastError = describe(error)
            }
        }
    }

    func setEnabled(_ enabled: Bool) {
        if enabled {
            start()
        } else {
            stop()
        }
    }

    func start() {
        guard isAvailable, !isBusy, status != .connected else { return }
        lastError = nil
        Task { @MainActor in
            do {
                let manager = try await configuredManager()
                if manager.connection.status == .connected { return }
                try manager.connection.startVPNTunnel()
            } catch {
                lastError = describe(error)
                status = manager?.connection.status ?? .invalid
            }
        }
    }

    func stop() {
        lastError = nil
        manager?.connection.stopVPNTunnel()
        if manager == nil { status = .disconnected }
    }

    private func configuredManager() async throws -> NETunnelProviderManager {
        let id = providerBundleID
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = all.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
        }) ?? NETunnelProviderManager()

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = id
        let rawPeer = (UserDefaults.standard.string(forKey: "peerIP") ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let peerCIDR: String
        let serverAddress: String
        if !rawPeer.isEmpty, InstallEngine.isValidIPv4(rawPeer) {
            peerCIDR = rawPeer + "/32"
            serverAddress = rawPeer
        } else {
            peerCIDR = TunnelConstants.defaultPeerIP
            serverAddress = "10.7.0.1"
        }
        proto.serverAddress = serverAddress
        proto.providerConfiguration = [
            TunnelConstants.ifaceIPConfigurationKey: TunnelConstants.defaultIfaceIP,
            TunnelConstants.peerIPConfigurationKey: peerCIDR,
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = TunnelConstants.configurationName
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        status = manager.connection.status
        return manager
    }

    private func describe(_ error: Error) -> String {
        let ns = error as NSError
        if ns.domain == NEVPNErrorDomain {
            switch ns.code {
            case NEVPNError.configurationDisabled.rawValue:
                return L("VPN 配置被系统停用，先关掉其他 VPN 再试")
            case NEVPNError.configurationInvalid.rawValue:
                return L("VPN 配置无效，重试会重新写入配置")
            case NEVPNError.configurationStale.rawValue:
                return L("VPN 配置已过期，重试一次")
            case NEVPNError.connectionFailed.rawValue:
                return L("隧道启动失败，确认签名包含 Network Extension 权限")
            default:
                return String(format: L("VPN 错误（%d）"), ns.code)
            }
        }
        return error.localizedDescription
    }
}
