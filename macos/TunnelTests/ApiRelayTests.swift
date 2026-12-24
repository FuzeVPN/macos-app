// SPDX-License-Identifier: MPL-2.0
//
// The loopback relay to the API (ApiRelay): which addresses and connections
// it accepts, and how it finds an address that answers. No test leaves this
// Mac: a local server takes the place of the API.

import Darwin
import Foundation
import Network
import XCTest

final class ApiRelayTests: XCTestCase {
    private typealias Extension = (type: Int, body: [UInt8])

    /// `bytes` preceded by their length in `size` bytes.
    private func block(_ size: Int, _ bytes: [UInt8]) -> [UInt8] {
        let length = (0..<size).reversed().map { UInt8((bytes.count >> (8 * $0)) & 0xff) }
        return length + bytes
    }

    private func serverName(_ name: String) -> Extension {
        let entry: [UInt8] = [0] + block(2, Array(name.utf8))
        return (type: 0, body: block(2, entry))
    }

    /// The first TLS record of a client.
    private func clientHello(_ extensions: [Extension]) -> [UInt8] {
        var list: [UInt8] = []
        for item in extensions {
            list += [UInt8(item.type >> 8), UInt8(item.type & 0xff)]
            list += block(2, item.body)
        }
        let random = [UInt8](repeating: 7, count: 32)
        var hello: [UInt8] = [3, 3]
        hello += random
        hello += block(1, random)
        hello += block(2, [0x13, 0x01, 0x13, 0x02])
        hello += block(1, [0])
        hello += block(2, list)
        let message: [UInt8] = [1] + block(3, hello)
        let header: [UInt8] = [22, 3, 1]
        return header + block(2, message)
    }

    private var apiHello: [UInt8] {
        clientHello([
            serverName(BootstrapDNS.apiHost),
            (type: 0x0017, body: []),
            (type: 0x0033, body: [UInt8](repeating: 1, count: 1258)),
            (type: 0x002b, body: [4, 3, 4, 3, 3]),
        ])
    }

    // MARK: Greeting

    private let token = [UInt8](repeating: 0x5a, count: ApiRelayGreeting.tokenBytes)

    private func verdict(_ hello: [UInt8]) -> ApiRelayGreeting.Verdict {
        ApiRelayGreeting.verdict(token + hello, token: token, host: BootstrapDNS.apiHost)
    }

    func testAGreetingIsAcceptedOnceTheWholeClientHelloIsThere() {
        let greeting = token + apiHello
        for count in 0..<greeting.count {
            XCTAssertEqual(
                ApiRelayGreeting.verdict(Array(greeting.prefix(count)), token: token, host: BootstrapDNS.apiHost),
                .incomplete, "\(count) bytes")
        }
        XCTAssertEqual(verdict(apiHello), .accepted)
        // Early data may follow the ClientHello.
        XCTAssertEqual(verdict(apiHello + [20, 3, 3, 0, 1, 1]), .accepted)
        XCTAssertLessThanOrEqual(greeting.count, ApiRelayGreeting.maximumBytes)
    }

    func testAGreetingForAnotherSiteIsRefused() {
        let api = serverName(BootstrapDNS.apiHost)
        for name in ["example.com", "fuzevpn.com", "api.fuzevpn.com.example.com", "xapi.fuzevpn.com", ""] {
            XCTAssertEqual(verdict(clientHello([serverName(name)])), .refused, name)
        }
        XCTAssertEqual(verdict(clientHello([])), .refused)
        XCTAssertEqual(verdict(clientHello([api, serverName("example.com")])), .refused)
        // Two names in one extension.
        var entries: [UInt8] = []
        for name in [BootstrapDNS.apiHost, "example.com"] { entries += [0] + block(2, Array(name.utf8)) }
        XCTAssertEqual(verdict(clientHello([(type: 0, body: block(2, entries))])), .refused)
        // The name in clear is not the one the server uses.
        XCTAssertEqual(verdict(clientHello([api, (type: 0xfe0d, body: [0, 0, 1, 0, 1, 9])])), .refused)
    }

    func testAnotherProtocolOrAMalformedClientHelloIsRefused() {
        XCTAssertEqual(verdict(Array("GET / HTTP/1.1\r\n".utf8)), .refused)
        XCTAssertEqual(verdict([23, 3, 3, 0, 1, 0]), .refused)
        XCTAssertEqual(verdict([22, 3, 3, 0xff, 0xff]), .refused)
        XCTAssertEqual(verdict([22, 3, 3, 0, 0]), .refused)
        // A record that ends before its ClientHello, or goes on after it.
        var hello = apiHello
        hello[8] &+= 1
        XCTAssertEqual(verdict(hello), .refused)
        hello[8] &-= 2
        XCTAssertEqual(verdict(hello), .refused)
    }

    func testAnotherTokenIsRefused() {
        var other = token
        other[31] ^= 1
        XCTAssertEqual(
            ApiRelayGreeting.verdict(other + apiHello, token: token, host: BootstrapDNS.apiHost), .refused)
        XCTAssertEqual(ApiRelayGreeting.verdict(token, token: [], host: BootstrapDNS.apiHost), .refused)
        XCTAssertNotEqual(ApiRelayGreeting.newToken(), ApiRelayGreeting.newToken())
        XCTAssertEqual(
            ApiRelayGreeting.endpoint(port: 4433, token: token),
            "127.0.0.1:4433/" + String(repeating: "5a", count: 32))
    }

    // MARK: Addresses

    func testTheAddressThatAnsweredComesFirstAndTheSilentOnesLast() {
        var targets = ApiRelayTargets()
        XCTAssertTrue(targets.isEmpty)
        targets.replace(with: ["a", "b", "c", "d"])
        targets.failed("a")
        targets.failed("b")
        XCTAssertEqual(targets.ordered, ["c", "d", "a", "b"])
        targets.answered("d")
        XCTAssertEqual(targets.ordered, ["d", "c", "a", "b"])
        targets.answered("a")
        targets.failed("a")
        XCTAssertEqual(targets.ordered, ["c", "d", "b", "a"])
        // A new answer of the resolvers keeps what is known of its addresses.
        targets.answered("d")
        targets.replace(with: ["b", "e", "d"])
        targets.failed("gone")
        XCTAssertEqual(targets.ordered, ["d", "e", "b"])
        targets.replace(with: [])
        XCTAssertTrue(targets.isEmpty)
        XCTAssertEqual(targets.ordered, [])
    }

    func testOnlyNumericAddressesStartTheRelay() {
        let relay = ApiRelay(physicalInterface: { nil })
        XCTAssertNil(relay.activePort)
        XCTAssertNil(relay.activate(addresses: []))
        XCTAssertNil(relay.activate(addresses: ["api.fuzevpn.com", "192.0.2.1:443", ""]))
        XCTAssertNil(relay.activePort)
    }

    func testTheEndpointIsStableAndHiddenWhileTheRelayIsOff() throws {
        let relay = ApiRelay(physicalInterface: { nil })
        defer { relay.deactivate(release: true) }
        let endpoint = try XCTUnwrap(relay.activate(addresses: ["192.0.2.1"]))
        let port = try XCTUnwrap(relay.activePort)
        XCTAssertTrue(endpoint.hasPrefix("127.0.0.1:\(port)/"))
        relay.deactivate()
        XCTAssertNil(relay.activePort)
        XCTAssertEqual(relay.activate(addresses: ["192.0.2.1"]), endpoint)
    }

    // MARK: Connections

    func testTheApplicationReachesTheApi() throws {
        let api = try Server()
        let relay = ApiRelay(physicalInterface: { nil }, dial: { api.dial($0) })
        defer { relay.deactivate(release: true) }
        let (port, secret) = try activate(relay, ["192.0.2.1"])

        let client = try Client(port: port)
        client.send(secret)
        client.send(Array(apiHello.prefix(700)))
        client.send(Array(apiHello.dropFirst(700)))
        // The server answers with what it received: no token, nothing lost.
        XCTAssertEqual(client.receive(apiHello.count), apiHello)
        client.send(Array("request".utf8))
        XCTAssertEqual(client.receive(7), Array("request".utf8))
    }

    func testNothingIsOpenedForAnotherProcessOrAnotherSite() throws {
        let api = try Server()
        let relay = ApiRelay(physicalInterface: { nil }, dial: { api.dial($0) })
        defer { relay.deactivate(release: true) }
        let (port, secret) = try activate(relay, ["192.0.2.1"])

        for greeting in [token + apiHello, apiHello, secret + clientHello([serverName("example.com")])] {
            let client = try Client(port: port)
            client.send(greeting)
            XCTAssertTrue(client.isClosed())
        }
        XCTAssertEqual(api.dialed, [])
    }

    func testHeldConnectionsDoNotKeepTheApplicationOut() throws {
        let api = try Server()
        let relay = ApiRelay(physicalInterface: { nil }, dial: { api.dial($0) })
        defer { relay.deactivate(release: true) }
        let (port, secret) = try activate(relay, ["192.0.2.1"])

        let held = try (0..<40).map { _ in try Client(port: port) }
        let client = try Client(port: port)
        client.send(secret + apiHello)
        XCTAssertEqual(client.receive(apiHello.count), apiHello)
        XCTAssertEqual(held.count, 40)
        XCTAssertTrue(held[0].isClosed())
    }

    func testAnAddressThatDoesNotAnswerIsSkippedAndTriedLast() throws {
        let api = try Server()
        api.silent = "192.0.2.1"
        let relay = ApiRelay(physicalInterface: { nil }, dial: { api.dial($0) })
        defer { relay.deactivate(release: true) }
        let (port, secret) = try activate(relay, ["192.0.2.1", "192.0.2.2"])

        for _ in 0..<2 {
            let client = try Client(port: port)
            client.send(secret + apiHello)
            XCTAssertEqual(client.receive(apiHello.count), apiHello)
        }
        XCTAssertEqual(api.dialed, ["192.0.2.1", "192.0.2.2", "192.0.2.2"])
    }

    /// Starts the relay as the application sees it: its port and its token.
    private func activate(_ relay: ApiRelay, _ addresses: [String]) throws -> (port: UInt16, token: [UInt8]) {
        let endpoint = try XCTUnwrap(relay.activate(addresses: addresses))
        let port = try XCTUnwrap(relay.activePort)
        let hexadecimal = Array(endpoint.dropFirst("127.0.0.1:\(port)/".count))
        let bytes = stride(from: 0, to: hexadecimal.count - 1, by: 2).compactMap { index in
            UInt8(String(hexadecimal[index...(index + 1)]), radix: 16)
        }
        XCTAssertEqual(bytes.count, ApiRelayGreeting.tokenBytes)
        return (port: UInt16(port), token: bytes)
    }

    private struct SocketError: Error {
        let code: Int32
    }

    /// Sends back what it receives, in the place of the API.
    private final class Server {
        private let queue = DispatchQueue(label: "ApiRelayTests.server")
        private let lock = NSLock()
        private let listener: NWListener
        private var connections: [NWConnection] = []
        private var hosts: [String] = []
        /// The address of the API that never answers.
        var silent: String?

        init() throws {
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = Network.NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: parameters)
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { state in
                if case .ready = state { ready.signal() }
            }
            listener.newConnectionHandler = { [weak self] connection in
                guard let self = self else { return }
                self.connections.append(connection)
                connection.start(queue: self.queue)
                self.echo(connection)
            }
            listener.start(queue: queue)
            guard ready.wait(timeout: .now() + 10) == .success else { throw SocketError(code: ETIMEDOUT) }
        }

        deinit {
            listener.cancel()
            for connection in connections { connection.cancel() }
        }

        private func echo(_ connection: NWConnection) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
                if let data = data { connection.send(content: data, completion: .contentProcessed { _ in }) }
                if !isComplete && error == nil { self?.echo(connection) }
            }
        }

        /// The addresses the relay tried.
        var dialed: [String] {
            lock.lock()
            defer { lock.unlock() }
            return hosts
        }

        func dial(_ host: Network.NWEndpoint.Host) -> NWConnection {
            let address = "\(host)"
            lock.lock()
            hosts.append(address)
            lock.unlock()
            // No interface has 127.0.0.2: macOS drops the packets.
            let target: Network.NWEndpoint.Host = address == silent ? "127.0.0.2" : "127.0.0.1"
            return NWConnection(host: target, port: listener.port ?? 1, using: .tcp)
        }
    }

    /// A local process connected to the relay, with blocking calls.
    private final class Client {
        private let descriptor: Int32

        init(port: UInt16) throws {
            descriptor = socket(AF_INET, SOCK_STREAM, 0)
            guard descriptor >= 0 else { throw SocketError(code: errno) }
            var timeout = timeval(tv_sec: 10, tv_usec: 0)
            var noSignal: Int32 = 1
            _ = setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = in_port_t(port).bigEndian
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let connected = connect(descriptor, address)
            guard connected == 0 else { throw SocketError(code: errno) }
        }

        deinit {
            if descriptor >= 0 { Darwin.close(descriptor) }
        }

        private func connect(_ descriptor: Int32, _ address: sockaddr_in) -> Int32 {
            withUnsafePointer(to: address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        func send(_ bytes: [UInt8]) {
            _ = bytes.withUnsafeBytes { Darwin.send(descriptor, $0.baseAddress, $0.count, 0) }
        }

        /// The next `count` bytes; fewer once the connection is closed or
        /// after 10 s without any.
        func receive(_ count: Int) -> [UInt8] {
            var result: [UInt8] = []
            while result.count < count {
                let room = count - result.count
                var buffer = [UInt8](repeating: 0, count: room)
                let size = recv(descriptor, &buffer, room, 0)
                if size <= 0 { break }
                result += buffer.prefix(size)
            }
            return result
        }

        func isClosed() -> Bool {
            var byte: UInt8 = 0
            let size = recv(descriptor, &byte, 1, 0)
            return size == 0 || (size < 0 && errno == ECONNRESET)
        }
    }
}
