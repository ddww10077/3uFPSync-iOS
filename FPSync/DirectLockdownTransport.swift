import Darwin
import Foundation

/// A VPN-free socket to this iPhone's own `lockdownd` (port 62078).
///
/// This is an independent implementation of the technique documented by
/// `zhosix/ldprobe` (AGPL-3.0); no ldprobe source is copied here. The socket is:
///
/// - `AF_INET6`, `IPV6_V6ONLY = 0`, so an IPv4-mapped destination works;
/// - bound to `lo0` with `IPV6_BOUND_IF`, so the sandbox lets port 62078
///   through; and
/// - addressed to `::ffff:<en0 / bridge100 IPv4>`, so lockdownd sees a real
///   on-link source address instead of a loopback-VPN peer.
///
/// This only opens the TCP connection. `DirectTunnel` turns it into a lockdown
/// session, answers the heartbeat, and starts CoreDeviceProxy to obtain the RSD
/// adapter and handshake used by the rest of the installer.
enum DirectLockdownTransport {
    static let lockdownPort: UInt16 = 62078

    struct Candidate: Equatable {
        let name: String
        let ip: String

        var role: String { name.hasPrefix("bridge") ? "个人热点" : "Wi-Fi" }
    }

    /// On-link IPv4 interfaces that lockdownd accepts as a source.
    /// Wi-Fi (`en*`) first, then the Personal Hotspot bridge (`bridge*`).
    static func candidates() -> [Candidate] {
        var interfaces: [(name: String, ip: String)] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let pointer = cursor {
            let entry = pointer.pointee
            defer { cursor = entry.ifa_next }

            guard let addr = entry.ifa_addr,
                  addr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let name = String(cString: entry.ifa_name)
            guard isCandidateName(name) else { continue }
            let flags = entry.ifa_flags
            guard flags & UInt32(IFF_UP) != 0,
                  flags & UInt32(IFF_LOOPBACK) == 0,
                  flags & UInt32(IFF_POINTOPOINT) == 0 else { continue }

            var sin = sockaddr_in()
            withUnsafeMutableBytes(of: &sin) { dst in
                let length = min(Int(addr.pointee.sa_len), dst.count)
                dst.copyBytes(from: UnsafeRawBufferPointer(start: UnsafeRawPointer(addr), count: length))
            }
            var raw = sin.sin_addr
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &raw, &text, socklen_t(text.count)) != nil else { continue }
            let ip = String(cString: text)
            guard !ip.hasPrefix("127."), !ip.hasPrefix("169.254.") else { continue }
            interfaces.append((name, ip))
        }

        let wifi = interfaces.filter { $0.name.hasPrefix("en") }
        let hotspot = interfaces.filter { $0.name.hasPrefix("bridge") }
        let ordered = wifi.filter { $0.name == "en0" }
            + wifi.filter { $0.name != "en0" }
            + hotspot
        return ordered.map { Candidate(name: $0.name, ip: $0.ip) }
    }

    static func isCandidateName(_ name: String) -> Bool {
        (name.hasPrefix("en") || name.hasPrefix("bridge")) && !name.hasPrefix("ap")
    }

    static var isAvailable: Bool { !candidates().isEmpty }

    /// Opens a connected socket to `port` sourced from `candidate`.
    /// The caller owns the returned descriptor.
    static func openSocket(from candidate: Candidate,
                           port: UInt16 = lockdownPort,
                           timeoutMs: Int32 = 2500,
                           log: ((String) -> Void)? = nil) -> Int32? {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { log?(String(format: LD("直连 socket：socket(AF_INET6) 失败 errno=%d"), Int(errno))); return nil }
        var ok = false
        defer { if !ok { close(fd) } }

        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                   socklen_t(MemoryLayout<Int32>.size))

        var v6only: Int32 = 0
        guard setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else { log?(String(format: LD("直连 socket：IPV6_V6ONLY 失败 errno=%d"), Int(errno))); return nil }

        var loIndex = if_nametoindex("lo0")
        guard loIndex != 0,
              setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &loIndex,
                         socklen_t(MemoryLayout<UInt32>.size)) == 0 else { log?(String(format: LD("直连 socket：IPV6_BOUND_IF(lo0) 失败 errno=%d"), Int(errno))); return nil }

        var dest = sockaddr_in6()
        dest.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        dest.sin6_family = sa_family_t(AF_INET6)
        dest.sin6_port = port.bigEndian
        let mapped = "::ffff:\(candidate.ip)"
        guard mapped.withCString({ inet_pton(AF_INET6, $0, &dest.sin6_addr) }) == 1 else {
            return nil
        }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let rc = withUnsafePointer(to: &dest) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if rc != 0 {
            let error = errno
            if error != EINPROGRESS && error != EWOULDBLOCK { log?(String(format: LD("直连 socket：connect 失败 errno=%d"), Int(error))); return nil }
            var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&descriptor, 1, timeoutMs) > 0 else { log?(String(format: LD("直连 socket：poll 超时/失败 errno=%d"), Int(errno))); return nil }
            var soError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length) == 0,
                  soError == 0 else { log?(String(format: LD("直连 socket：SO_ERROR=%d errno=%d"), Int(soError), Int(errno))); return nil }
        }

        // idevice's FFI uses blocking reads and writes.
        _ = fcntl(fd, F_SETFL, flags)
        ok = true
        log?(String(format: LD("直连 socket：已连接 %@ %@:%d fd=%d"), candidate.name, candidate.ip, Int(port), Int(fd)))
        return fd
    }
}
