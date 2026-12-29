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

    /// One observation: a network change must not pair the new service's
    /// resolvers with the previous interface's socket binding.
    struct Path: Equatable {
        var interfaceIndex: UInt32
        var interfaceName: String
        var ipv6Only: Bool
    }

    private let currentPath: () -> Path?
    private let readResolvers: (Path) -> [String]?

    init(currentPath: @escaping () -> Path?, readResolvers: ((Path) -> [String]?)? = nil) {
        self.currentPath = currentPath
        self.readResolvers = readResolvers ?? DirectResolver.systemResolvers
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
        guard let path = currentPath(), path.ipv6Only,
              let server = IpPrefix.parseHost(address), !server.ipv6 else { return [] }
        let deadline = min(MonotonicClock.nowMs() + DirectResolver.nat64BudgetMs, connectionDeadline)
        let addresses = Nat64.addresses(
            of: Array(server.bytes.prefix(4)), servers: physicalServers(on: path, ipv4Only: false), deadline: deadline
        ) { server, message, tcp, attemptDeadline in
            guard self.currentPath() == path else { return nil }
            return DirectResolver.exchange(server: server, query: message, tcp: tcp, deadline: attemptDeadline)
        }
        return currentPath() == path ? addresses.map { $0.text } : []
    }

    /// ResolveDirectAddresses: A and AAAA from the first server with a
    /// usable answer for this path. IPv4 only requests A, except for the
    /// diagnostic AAAA check of endpoint lookups.
    private func resolve(host: String, publicOnly: Bool, ipv4Only: Bool, connectionDeadline: UInt64,
                         maximumAddresses: Int) -> [String]? {
        guard let canonical = BootstrapDNS.canonicalHost(host) else { return nil }
        let started = MonotonicClock.nowMs()
        let local = started + DirectResolver.lookupBudgetMs
        let deadline = connectionDeadline != 0 ? min(local, connectionDeadline) : local
        guard started < deadline, let path = currentPath() else { return nil }
        let servers = physicalServers(on: path, ipv4Only: ipv4Only)
        guard !servers.isEmpty else { return nil }
        let resolved = BootstrapDNS.lookupServers(
            servers, host: canonical, publicOnly: publicOnly, ipv4Only: ipv4Only,
            deadline: deadline, maximumAddresses: maximumAddresses, preferIpv6: path.ipv6Only
        ) { server, message, tcp, attemptDeadline in
            guard self.currentPath() == path else { return nil }
            return DirectResolver.exchange(server: server, query: message, tcp: tcp, deadline: attemptDeadline)
        }
        guard let addresses = resolved, !addresses.isEmpty, currentPath() == path else { return nil }
        return addresses.map { $0.text }
    }

    // MARK: Servers of the physical service

    /// Unknown interface or unreadable DNS settings: wait for a later
    /// lookup. Only a known service with no usable resolver gets the fallback.
    func physicalServers(on path: Path, ipv4Only: Bool) -> [Server] {
        let index = path.interfaceIndex
        guard index != 0, !path.interfaceName.isEmpty, let texts = readResolvers(path),
              currentPath() == path else { return [] }
        let limit = 8
        var servers: [Server] = []
        // On a path without IPv4, configured IPv4 servers must not use
        // all the slots before an IPv6 resolver announced by the network.
        // Preserve the configured order within each group.
        var deferred: [Server] = []
        for text in texts {
            if servers.count == limit { break }
            guard let server = DirectResolver.server(text, interfaceIndex: index) else { continue }
            if ipv4Only && server.ipv6 { continue }
            let later = path.ipv6Only && !ipv4Only && !server.ipv6
            if later && deferred.count == limit { continue }
            let duplicate = (later ? deferred : servers).contains { existing in
                existing.ipv6 == server.ipv6 && existing.length == server.length &&
                    DirectResolver.sameAddress(existing, server)
            }
            if duplicate { continue }
            if later { deferred.append(server) } else { servers.append(server) }
        }
        servers.append(contentsOf: deferred.prefix(limit - servers.count))
        if servers.isEmpty {
            servers = DirectResolver.fallbackServers.compactMap { DirectResolver.server($0, interfaceIndex: index) }
        }
        return servers
    }

    private static func systemResolvers(_ path: Path) -> [String]? {
        // Read the service associations and both sources of DNS settings
        // together. A failed read and an empty DNS dictionary are distinct.
        let patterns = ["State:/Network/Service/[^/]+/IPv[46]", "State:/Network/Service/[^/]+/DNS",
                        "Setup:/Network/Service/[^/]+/DNS"]
        guard if_nametoindex(path.interfaceName) == path.interfaceIndex,
              let store = SCDynamicStoreCreate(nil, "com.fuzevpn.mac.tunnel.dns" as CFString, nil, nil),
              let records = SCDynamicStoreCopyMultiple(store, nil, patterns as CFArray)
                as? [String: [String: Any]] else { return nil }
        return serviceResolvers(interfaceName: path.interfaceName, records: records)
    }

    /// The resolvers typed in Settings (`Setup:`), which macOS uses instead
    /// of the announced ones, then the announced ones (`State:`): a typed one
    /// may be out of reach of the physical interface.
    static func serviceResolvers(interfaceName: String, records: [String: [String: Any]]) -> [String]? {
        var services: [String] = []
        let stateKeys = records.keys.filter { $0.hasPrefix("State:/Network/Service/") }.sorted()
        for family in ["IPv4", "IPv6"] {
            for key in stateKeys where key.hasSuffix("/\(family)") {
                guard let name = records[key]?["InterfaceName"] as? String, name == interfaceName else { continue }
                let parts = key.components(separatedBy: "/")
                guard parts.count == 5 else { continue }
                if !services.contains(parts[3]) { services.append(parts[3]) }
            }
        }
        guard !services.isEmpty else { return nil }
        var result: [String] = []
        for domain in ["Setup:", "State:"] {
            for service in services {
                let key = "\(domain)/Network/Service/\(service)/DNS"
                guard let values = records[key]?["ServerAddresses"] else { continue }
                guard let addresses = values as? [String] else { return nil }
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
            // A mapped IPv4 address uses IPv4 transport. Apply the same
            // local-address checks, selection and deduplication to both forms.
            if bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
                let ipv4 = bytes.suffix(4).map { String($0) }.joined(separator: ".")
                return server(ipv4, interfaceIndex: interfaceIndex)
            }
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
        var index = server.interfaceIndex
        let level = server.ipv6 ? IPPROTO_IPV6 : IPPROTO_IP
        let option = server.ipv6 ? ipv6BoundInterface : ipBoundInterface
        guard index != 0, setsockopt(fd, level, option, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            return false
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
