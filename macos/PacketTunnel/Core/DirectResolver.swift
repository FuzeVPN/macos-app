// SPDX-License-Identifier: MPL-2.0
//
// Direct DNS client bound to the physical network. The system resolver is
// pointed at the VPN resolvers or at the standby black hole, so endpoint
// names and the API bootstrap host are resolved here: UDP (TCP on
// truncation), 1 s per exchange, 6 s per lookup, against the resolvers of
// the physical service read from SCDynamicStore, every socket bound to the
// physical interface (IP_BOUND_IF / IPV6_BOUND_IF): the ones typed in
// Settings, then the ones the network announced. Public resolvers are used
// only when the service has none (network-protection spec 5.10).
// Split-tunnel domains are never asked here, but through the tunnel
// (SplitDomainRoutes).

import Darwin
import Foundation
import SystemConfiguration

final class DirectResolver {
    /// `IP_BOUND_IF` and `IPV6_BOUND_IF` (netinet/in.h, netinet6/in6.h).
    private static let ipBoundInterface: Int32 = 25
    private static let ipv6BoundInterface: Int32 = 125
    private static let fallbackServers = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
    static let lookupBudgetMs: UInt64 = 6000
    static let nat64BudgetMs: UInt64 = 3000

    struct Server {
        var ipv6: Bool
        var storage: sockaddr_storage
        var length: socklen_t
        var interfaceIndex: UInt32
    }

    private let interfaceIndex: () -> UInt32
    private let interfaceName: () -> String?
    /// Whether the physical network carries IPv6 and no IPv4.
    private let ipv6Only: () -> Bool

    init(interfaceIndex: @escaping () -> UInt32, interfaceName: @escaping () -> String?,
         ipv6Only: @escaping () -> Bool) {
        self.interfaceIndex = interfaceIndex
        self.interfaceName = interfaceName
        self.ipv6Only = ipv6Only
    }

    // MARK: Public lookups

    /// ResolveApiBootstrapAddresses: public unicast addresses of the API host.
    func resolveApiAddresses(ipv4Only: Bool) -> [String]? {
        resolve(host: BootstrapDNS.apiHost, publicOnly: true, ipv4Only: ipv4Only,
                connectionDeadline: 0, maximumAddresses: BootstrapDNS.maximumAddresses)
    }

    /// ResolveWireGuardEndpointAddresses.
    func resolveEndpoint(host: String, ipv4Only: Bool, connectionDeadline: UInt64) -> [String]? {
        resolve(host: host, publicOnly: false, ipv4Only: ipv4Only,
                connectionDeadline: connectionDeadline, maximumAddresses: BootstrapDNS.maximumAddresses)
    }

    /// The IPv6 addresses that reach the IPv4 server `address` on a physical
    /// network without IPv4, through its NAT64. Empty on every other network
    /// and when no NAT64 is found.
    func nat64Addresses(of address: String, connectionDeadline: UInt64) -> [String] {
        guard ipv6Only(), let server = IpPrefix.parseHost(address), !server.ipv6 else { return [] }
        let deadline = min(MonotonicClock.nowMs() + DirectResolver.nat64BudgetMs, connectionDeadline)
        return Nat64.addresses(
            of: Array(server.bytes.prefix(4)), servers: physicalServers(ipv4Only: false), deadline: deadline
        ) { server, message, tcp, attemptDeadline in
            DirectResolver.exchange(server: server, query: message, tcp: tcp, deadline: attemptDeadline)
        }.map { $0.text }
    }

    /// ResolveDirectAddresses: A and AAAA from the first server that answers
    /// (A only with IPv4 only, except the AAAA check of endpoint lookups).
    private func resolve(host: String, publicOnly: Bool, ipv4Only: Bool, connectionDeadline: UInt64,
                         maximumAddresses: Int) -> [String]? {
        guard let canonical = BootstrapDNS.canonicalHost(host) else { return nil }
        let started = MonotonicClock.nowMs()
        let local = started + DirectResolver.lookupBudgetMs
        let deadline = connectionDeadline != 0 ? min(local, connectionDeadline) : local
        guard started < deadline else { return nil }
        let servers = physicalServers(ipv4Only: ipv4Only)
        guard !servers.isEmpty else { return nil }
        let resolved = BootstrapDNS.lookupServers(
            servers, host: canonical, publicOnly: publicOnly, ipv4Only: ipv4Only,
            deadline: deadline, maximumAddresses: maximumAddresses
        ) { server, message, tcp, attemptDeadline in
            DirectResolver.exchange(server: server, query: message, tcp: tcp, deadline: attemptDeadline)
        }
        guard let addresses = resolved, !addresses.isEmpty else { return nil }
        return addresses.map { $0.text }
    }

    // MARK: Servers of the physical service

    /// Resolvers of the physical service carrying `interfaceName()`, from
    /// SCDynamicStore; the public fallback when it has none.
    func physicalServers(ipv4Only: Bool) -> [Server] {
        let index = interfaceIndex()
        var texts: [String] = []
        if let name = interfaceName() {
            texts = DirectResolver.serviceResolvers(interfaceName: name)
        }
        var servers: [Server] = []
        for text in texts {
            guard servers.count < 8, let server = DirectResolver.server(text, interfaceIndex: index) else { continue }
            if ipv4Only && server.ipv6 { continue }
            let duplicate = servers.contains { existing in
                existing.ipv6 == server.ipv6 && existing.length == server.length &&
                    DirectResolver.sameAddress(existing, server)
            }
            if !duplicate { servers.append(server) }
        }
        if servers.isEmpty {
            servers = DirectResolver.fallbackServers.compactMap { DirectResolver.server($0, interfaceIndex: index) }
        }
        return servers
    }

    private static func serviceResolvers(interfaceName: String) -> [String] {
        guard let store = SCDynamicStoreCreate(nil, "com.fuzevpn.mac.tunnel.dns" as CFString, nil, nil) else {
            return []
        }
        return serviceResolvers(interfaceName: interfaceName, keys: { pattern in
            SCDynamicStoreCopyKeyList(store, pattern as CFString) as? [String] ?? []
        }, value: { key in
            SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
        })
    }

    /// The resolvers typed in Settings (`Setup:`), which macOS uses instead
    /// of the announced ones, then the announced ones (`State:`): a typed one
    /// may be out of reach of the physical interface.
    static func serviceResolvers(interfaceName: String, keys: (String) -> [String],
                                 value: (String) -> [String: Any]?) -> [String] {
        var services: [String] = []
        for family in ["IPv4", "IPv6"] {
            for key in keys("State:/Network/Service/[^/]+/\(family)") {
                guard let name = value(key)?["InterfaceName"] as? String, name == interfaceName else { continue }
                let parts = key.components(separatedBy: "/")
                guard parts.count == 5 else { continue }
                if !services.contains(parts[3]) { services.append(parts[3]) }
            }
        }
        var result: [String] = []
        for domain in ["Setup:", "State:"] {
            for service in services {
                let settings = value("\(domain)/Network/Service/\(service)/DNS")
                guard let addresses = settings?["ServerAddresses"] as? [String] else { continue }
                for address in addresses where !result.contains(address) {
                    result.append(address)
                }
            }
        }
        return result
    }

    static func server(_ text: String, interfaceIndex: UInt32) -> Server? {
        let parts = text.split(separator: "%", maxSplits: 1).map(String.init)
        guard let host = parts.first, !host.isEmpty else { return nil }
        var storage = sockaddr_storage()
        if host.contains(":") {
            var address = in6_addr()
            guard inet_pton(AF_INET6, host, &address) == 1 else { return nil }
            let bytes = withUnsafeBytes(of: &address) { Array($0) }
            // Unspecified and multicast resolvers are never queried, nor is
            // one of this Mac: it is not on the physical interface.
            if bytes.dropLast().allSatisfy({ $0 == 0 }) && bytes[15] <= 1 || bytes[0] == 0xff { return nil }
            var socketAddress = sockaddr_in6()
            socketAddress.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            socketAddress.sin6_family = sa_family_t(AF_INET6)
            socketAddress.sin6_port = in_port_t(53).bigEndian
            socketAddress.sin6_addr = address
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 {
                // Link-local resolver: scope it to its interface.
                var scope = interfaceIndex
                if parts.count == 2 {
                    let named = if_nametoindex(parts[1])
                    if named != 0 { scope = named }
                }
                guard scope != 0 else { return nil }
                socketAddress.sin6_scope_id = scope
            }
            withUnsafeMutableBytes(of: &storage) { target in
                withUnsafeBytes(of: &socketAddress) { source in
                    target.copyMemory(from: source)
                }
            }
            return Server(ipv6: true, storage: storage, length: socklen_t(MemoryLayout<sockaddr_in6>.size),
                          interfaceIndex: interfaceIndex)
        }
        var address = in_addr()
        guard inet_pton(AF_INET, host, &address) == 1 else { return nil }
        let value = UInt32(bigEndian: address.s_addr)
        if value == 0 || value == 0xffff_ffff || value >> 24 == 127 || (value & 0xf000_0000) == 0xe000_0000 {
            return nil
        }
        var socketAddress = sockaddr_in()
        socketAddress.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        socketAddress.sin_family = sa_family_t(AF_INET)
        socketAddress.sin_port = in_port_t(53).bigEndian
        socketAddress.sin_addr = address
        withUnsafeMutableBytes(of: &storage) { target in
            withUnsafeBytes(of: &socketAddress) { source in
                target.copyMemory(from: source)
            }
        }
        return Server(ipv6: false, storage: storage, length: socklen_t(MemoryLayout<sockaddr_in>.size),
                      interfaceIndex: interfaceIndex)
    }

    private static func sameAddress(_ left: Server, _ right: Server) -> Bool {
        var a = left.storage
        var b = right.storage
        let length = Int(left.length)
        let first = withUnsafeBytes(of: &a) { Array($0.prefix(length)) }
        let second = withUnsafeBytes(of: &b) { Array($0.prefix(length)) }
        return first == second
    }

    // MARK: Socket exchange

    private static func remainingMs(_ deadline: UInt64) -> Int32? {
        let now = MonotonicClock.nowMs()
        guard now < deadline else { return nil }
        return Int32(clamping: deadline - now)
    }

    /// Waits until the descriptor is readable or writable, before `deadline`.
    private static func ready(_ fd: Int32, write: Bool, deadline: UInt64) -> Bool {
        while true {
            guard let timeout = remainingMs(deadline) else { return false }
            var descriptor = pollfd(fd: fd, events: Int16(write ? POLLOUT : POLLIN), revents: 0)
            let result = poll(&descriptor, 1, timeout)
            if result > 0 {
                return descriptor.revents & Int16(POLLNVAL) == 0
            }
            if result == 0 { return false }
            if errno != EINTR { return false }
        }
    }

    private static func connectSocket(_ fd: Int32, server: Server, deadline: UInt64) -> Bool {
        var noSignal: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        if server.interfaceIndex != 0 {
            var index = server.interfaceIndex
            let level = server.ipv6 ? IPPROTO_IPV6 : IPPROTO_IP
            let option = server.ipv6 ? ipv6BoundInterface : ipBoundInterface
            guard setsockopt(fd, level, option, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
                return false
            }
        }
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return false }
        var storage = server.storage
        let result = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                connect(fd, address, server.length)
            }
        }
        if result == 0 { return true }
        guard errno == EINPROGRESS, ready(fd, write: true, deadline: deadline) else { return false }
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0
    }

    private static func transfer(_ fd: Int32, _ buffer: UnsafeMutableRawBufferPointer, write: Bool,
                                 deadline: UInt64) -> Bool {
        guard let base = buffer.baseAddress else { return buffer.count == 0 }
        var done = 0
        while done < buffer.count {
            guard ready(fd, write: write, deadline: deadline) else { return false }
            let pointer = base.advanced(by: done)
            let count = buffer.count - done
            let result = write ? Darwin.send(fd, pointer, count, 0) : recv(fd, pointer, count, 0)
            if result < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            if result <= 0 { return false }
            done += result
        }
        return true
    }

    /// One DNS exchange with one server (UDP, or TCP after truncation).
    static func exchange(server: Server, query: [UInt8], tcp: Bool, deadline: UInt64) -> [UInt8]? {
        let fd = socket(server.ipv6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM,
                        tcp ? IPPROTO_TCP : IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        guard connectSocket(fd, server: server, deadline: deadline) else { return nil }
        if tcp {
            var frame: [UInt8] = [UInt8(query.count >> 8), UInt8(query.count & 0xff)] + query
            guard frame.withUnsafeMutableBytes({ transfer(fd, $0, write: true, deadline: deadline) }) else { return nil }
            var prefix: [UInt8] = [0, 0]
            guard prefix.withUnsafeMutableBytes({ transfer(fd, $0, write: false, deadline: deadline) }) else { return nil }
            let length = (Int(prefix[0]) << 8) | Int(prefix[1])
            guard length >= 12, length <= BootstrapDNS.maximumResponse else { return nil }
            var response = [UInt8](repeating: 0, count: length)
            guard response.withUnsafeMutableBytes({ transfer(fd, $0, write: false, deadline: deadline) }) else {
                return nil
            }
            return response
        }
        guard ready(fd, write: true, deadline: deadline) else { return nil }
        let sent = query.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        guard sent == query.count else { return nil }
        while true {
            guard ready(fd, write: false, deadline: deadline) else { return nil }
            var response = [UInt8](repeating: 0, count: BootstrapDNS.maximumResponse)
            let size = response.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
            if size < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard size > 0 else { return nil }
            response.removeSubrange(size..<response.count)
            return response
        }
    }
}
