// SPDX-License-Identifier: MPL-2.0
//
// Loopback API relay (wireguard-channel spec 14.11). While the kill switch
// blocks everything (standby or connecting), the application still has to
// reach the control plane. It connects to 127.0.0.1:<port>; each accepted
// connection is spliced, byte for byte, to one of the addresses of
// api.fuzevpn.com that the provider resolved itself, on port 443, through
// the physical interface. TLS stays end to end between the application and
// the API (certificate and host name checked by the application); the relay
// sees ciphertext only.
//
// Any process can reach a loopback port, and the addresses of the API belong
// to a CDN that serves many other sites. Each connection therefore opens with
// the relay's token, which only the application receives, in the reply to
// its provider message, then with a TLS ClientHello for the API host. Nothing
// is opened on the physical network before both are checked.

import Foundation
import os
import Network

/// The first bytes of a connection to the relay: the token, then a
/// ClientHello that names the API host, whole in one TLS record, which is how
/// the application's TLS library sends it.
enum ApiRelayGreeting {
    enum Verdict: Equatable {
        case incomplete
        case refused
        case accepted
    }

    static let tokenBytes = 32
    /// Longest payload of a TLS record.
    private static let maximumRecord = 16384
    /// No verdict needs more bytes: the token, a record header, a record.
    static let maximumBytes = tokenBytes + 5 + maximumRecord

    static func newToken() -> [UInt8] {
        (0..<tokenBytes).map { _ in UInt8.random(in: UInt8.min...UInt8.max) }
    }

    /// What the application receives: "127.0.0.1:<port>/<token in hexadecimal>".
    static func endpoint(port: UInt16, token: [UInt8]) -> String {
        "127.0.0.1:\(port)/" + token.map { String(format: "%02x", $0) }.joined()
    }

    static func verdict(_ bytes: [UInt8], token: [UInt8], host: String) -> Verdict {
        guard bytes.count >= tokenBytes else { return .incomplete }
        // In constant time.
        var difference: UInt8 = token.count == tokenBytes ? 0 : 1
        for (received, expected) in zip(bytes, token) { difference |= received ^ expected }
        guard difference == 0 else { return .refused }
        return clientHello(bytes.dropFirst(tokenBytes), host: host)
    }

    /// Whether `bytes` start with a ClientHello for `host`.
    private static func clientHello(_ bytes: ArraySlice<UInt8>, host: String) -> Verdict {
        var input = Reader(bytes: bytes)
        guard let content = input.integer(1) else { return .incomplete }
        guard content == 22 else { return .refused }  // handshake
        guard let version = input.integer(2), let length = input.integer(2) else { return .incomplete }
        guard version >> 8 == 3, length <= maximumRecord else { return .refused }
        guard let payload = input.take(length) else { return .incomplete }
        var hello = Reader(bytes: payload)
        guard hello.integer(1) == 1, hello.integer(3) == hello.bytes.count,  // client_hello, alone in the record
              hello.take(2 + 32) != nil,  // version, random
              hello.vector(1) != nil, hello.vector(2) != nil, hello.vector(1) != nil,  // session, ciphers, compression
              var extensions = hello.vector(2), hello.bytes.isEmpty else { return .refused }
        var named = false
        while !extensions.bytes.isEmpty {
            guard let type = extensions.integer(2), var body = extensions.vector(2) else { return .refused }
            switch type {
            case 0:  // server_name: one host_name entry
                guard !named, var names = body.vector(2), body.bytes.isEmpty, names.integer(1) == 0,
                      let name = names.vector(2), names.bytes.isEmpty,
                      name.bytes.elementsEqual(host.utf8) else { return .refused }
                named = true
            case 0xfe0d:  // encrypted_client_hello: the server would use the name hidden in it
                return .refused
            default:
                break
            }
        }
        return named ? .accepted : .refused
    }

    /// Big-endian integers and length-prefixed blocks of a TLS message.
    private struct Reader {
        var bytes: ArraySlice<UInt8>

        mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
            guard count <= bytes.count else { return nil }
            let block = bytes.prefix(count)
            bytes = bytes.dropFirst(count)
            return block
        }

        mutating func integer(_ size: Int) -> Int? {
            take(size)?.reduce(0) { ($0 << 8) | Int($1) }
        }

        /// A block preceded by its length in `size` bytes.
        mutating func vector(_ size: Int) -> Reader? {
            guard let count = integer(size), let block = take(count) else { return nil }
            return Reader(bytes: block)
        }
    }
}

/// The addresses of the API and what the connections learned about them: a
/// new connection starts with the one that answered last, and ends with those
/// that did not answer.
struct ApiRelayTargets {
    private var addresses: [String] = []
    private var working: String?
    private var failing: [String] = []

    var isEmpty: Bool { addresses.isEmpty }

    var ordered: [String] {
        let untried = addresses.filter { $0 != working && !failing.contains($0) }
        let ranked = (working.map { [$0] } ?? []) + untried + failing
        // DirectResolver puts an IPv6 address ahead of an IPv4 one only
        // on a path without IPv4. A success on the old path cannot take
        // precedence over that, even if its reply arrives after refresh.
        guard addresses.first?.contains(":") == true else { return ranked }
        return ranked.filter { $0.contains(":") } + ranked.filter { !$0.contains(":") }
    }

    mutating func replace(with newAddresses: [String]) {
        addresses = newAddresses
        failing.removeAll { !newAddresses.contains($0) }
        if let known = working, !newAddresses.contains(known) { working = nil }
    }

    mutating func answered(_ address: String) {
        guard addresses.contains(address) else { return }
        working = address
        failing.removeAll { $0 == address }
    }

    mutating func failed(_ address: String) {
        guard addresses.contains(address) else { return }
        if working == address { working = nil }
        failing.removeAll { $0 == address }
        failing.append(address)
    }
}

/// Idle time uses the same monotonic clock as the dispatch timer. A clock
/// adjustment must neither abort a request nor keep a silent pair alive.
struct ApiRelayActivity {
    private static let idleTimeoutMs: UInt64 = 60_000
    private let nowMs: () -> UInt64
    private var lastActivityMs: UInt64

    init(nowMs: @escaping () -> UInt64 = MonotonicClock.nowMs) {
        self.nowMs = nowMs
        lastActivityMs = nowMs()
    }

    mutating func record() {
        lastActivityMs = nowMs()
    }

    var idle: Bool {
        let now = nowMs()
        return now >= lastActivityMs && now - lastActivityMs >= ApiRelayActivity.idleTimeoutMs
    }
}

final class ApiRelay {
    /// Connections of the application.
    private static let maximumPairs = 16
    /// Connections whose greeting is not complete, and the time they have.
    private static let maximumWaiting = 16
    private static let greetingTimeout: TimeInterval = 5
    /// Per address. The application gives up on a connection after 10 s.
    private static let connectTimeout: TimeInterval = 3
    private static let chunk = 65536
    private static let apiPort: Network.NWEndpoint.Port = 443

    private final class Pair {
        let inbound: NWConnection
        var outbound: NWConnection?
        /// What the application sent so far, until it is checked and sent on.
        var greeting: [UInt8] = []
        var admitted = false
        var connected = false
        /// A TCP handshake says nothing about whether the server will
        /// answer the ClientHello. Only its first bytes earn preference.
        var awaitingReply: String?
        var activity = ApiRelayActivity()
        var closed = false
        var inboundFinished = false
        var outboundFinished = false

        init(inbound: NWConnection) {
            self.inbound = inbound
        }
    }

    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.relay")
    private let dial: (Network.NWEndpoint.Host) -> NWConnection
    private let token = ApiRelayGreeting.newToken()
    private var listener: NWListener?
    private var port: UInt16 = 0
    private var active = false
    private var targets = ApiRelayTargets()
    private var pairs: [ObjectIdentifier: Pair] = [:]
    /// The pairs not admitted yet, oldest first.
    private var waiting: [Pair] = []
    private var sweepTimer: DispatchSourceTimer?

    /// `dial` replaces the connection to an address of the API in tests.
    init(physicalInterface: @escaping () -> NWInterface?,
         dial: ((Network.NWEndpoint.Host) -> NWConnection)? = nil) {
        if let dial = dial {
            self.dial = dial
            return
        }
        self.dial = { host -> NWConnection in
            let parameters = NWParameters.tcp
            if let interface = physicalInterface() {
                parameters.requiredInterface = interface
            }
            parameters.prohibitedInterfaceTypes = [.loopback]
            return NWConnection(host: host, port: ApiRelay.apiPort, using: parameters)
        }
    }

    /// Loopback port while the relay accepts connections, else nil.
    var activePort: Int? {
        queue.sync { active && port != 0 ? Int(port) : nil }
    }

    /// Starts (or keeps) the relay toward `addresses` (numeric IPs). The port
    /// and the token are stable for the life of the provider. Returns the
    /// endpoint for the application, a secret (never logged), or nil.
    func activate(addresses: [String], timeout: TimeInterval = 3) -> String? {
        let numeric = addresses.filter { IpPrefix.parseHost($0) != nil }
        guard !numeric.isEmpty else { return nil }
        let ready = DispatchSemaphore(value: 0)
        var needsWait = false
        queue.sync {
            targets.replace(with: numeric)
            active = true
            if listener == nil {
                needsWait = startListener(ready)
            }
            startSweep()
        }
        if needsWait && ready.wait(timeout: .now() + timeout) == .timedOut {
            TunnelLog.relay.error("relay listener_timeout")
        }
        return queue.sync { () -> String? in
            guard active, port != 0 else { return nil }
            return ApiRelayGreeting.endpoint(port: port, token: token)
        }
    }

    /// Stops accepting and closes every relayed connection. The listener (and
    /// its port) stays for a later activation unless `release` is true.
    func deactivate(release: Bool = false) {
        queue.sync {
            active = false
            targets.replace(with: [])
            for pair in Array(pairs.values) { close(pair) }
            pairs.removeAll()
            waiting.removeAll()
            sweepTimer?.cancel()
            sweepTimer = nil
            if release {
                listener?.cancel()
                listener = nil
                port = 0
            }
        }
    }

    // MARK: Queue-confined

    private func startListener(_ ready: DispatchSemaphore) -> Bool {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = Network.NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
        parameters.allowLocalEndpointReuse = false
        guard let created = try? NWListener(using: parameters) else {
            TunnelLog.relay.error("relay listener_failed")
            return false
        }
        listener = created
        var signalled = false
        created.stateUpdateHandler = { [weak self, weak created] state in
            guard let self = self, let created = created else { return }
            switch state {
            case .ready:
                self.port = created.port?.rawValue ?? 0
                if !signalled {
                    signalled = true
                    ready.signal()
                }
            case .failed:
                TunnelLog.relay.error("relay listener_failed")
                created.cancel()
                if self.listener === created {
                    self.listener = nil
                    self.port = 0
                }
                if !signalled {
                    signalled = true
                    ready.signal()
                }
            default:
                break
            }
        }
        created.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }
        created.start(queue: queue)
        return true
    }

    private static func isLoopback(_ endpoint: Network.NWEndpoint?) -> Bool {
        guard case .hostPort(let host, _)? = endpoint else { return false }
        switch host {
        case .ipv4(let address):
            return address.rawValue.first == 127
        case .ipv6(let address):
            return address == IPv6Address.loopback
        default:
            return false
        }
    }

    private func accept(_ connection: NWConnection) {
        guard active, !targets.isEmpty,
              ApiRelay.isLoopback(connection.currentPath?.remoteEndpoint ?? connection.endpoint) else {
            connection.cancel()
            return
        }
        let pair = Pair(inbound: connection)
        pairs[ObjectIdentifier(pair)] = pair
        waiting.append(pair)
        // The application greets at once: a process that holds connections
        // only loses its own oldest one.
        if waiting.count > ApiRelay.maximumWaiting { close(waiting[0]) }
        connection.stateUpdateHandler = { [weak self, weak pair] state in
            guard let self = self, let pair = pair else { return }
            switch state {
            case .failed, .cancelled:
                self.close(pair)
            default:
                break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + ApiRelay.greetingTimeout) { [weak self, weak pair] in
            guard let self = self, let pair = pair, !pair.admitted else { return }
            self.close(pair)
        }
        receiveGreeting(pair)
    }

    private func receiveGreeting(_ pair: Pair) {
        let room = ApiRelayGreeting.maximumBytes - pair.greeting.count
        pair.inbound.receive(minimumIncompleteLength: 1, maximumLength: room) {
            [weak self, weak pair] data, _, isComplete, error in
            guard let self = self, let pair = pair, !pair.closed else { return }
            if let data = data { pair.greeting.append(contentsOf: data) }
            guard !isComplete, error == nil else {
                self.close(pair)
                return
            }
            switch ApiRelayGreeting.verdict(pair.greeting, token: self.token, host: BootstrapDNS.apiHost) {
            case .incomplete:
                self.receiveGreeting(pair)
            case .refused:
                self.close(pair)
            case .accepted:
                self.admit(pair)
            }
        }
    }

    private func admit(_ pair: Pair) {
        guard pairs.count - waiting.count < ApiRelay.maximumPairs else {
            close(pair)
            return
        }
        waiting.removeAll { $0 === pair }
        pair.admitted = true
        pair.activity.record()
        connect(pair, addresses: targets.ordered[...])
    }

    /// Opens the outbound side toward the first of `addresses`, then toward
    /// the next ones when it does not answer.
    private func connect(_ pair: Pair, addresses: ArraySlice<String>) {
        guard !pair.closed, active, let address = addresses.first,
              let host = IPAddressParser.address(address) else {
            close(pair)
            return
        }
        let outbound = dial(host)
        pair.outbound = outbound
        outbound.stateUpdateHandler = { [weak self, weak pair] state in
            guard let self = self, let pair = pair, pair.outbound === outbound else { return }
            switch state {
            case .ready:
                if !pair.connected {
                    pair.awaitingReply = address
                    self.splice(pair, outbound)
                }
            case .waiting, .failed:
                if pair.connected {
                    self.close(pair)
                } else {
                    self.connectNext(pair, addresses: addresses)
                }
            case .cancelled:
                if pair.connected { self.close(pair) }
            default:
                break
            }
        }
        outbound.start(queue: queue)
        // A network that drops the packets reports nothing for a minute.
        queue.asyncAfter(deadline: .now() + ApiRelay.connectTimeout) { [weak self, weak pair, weak outbound] in
            guard let self = self, let pair = pair, let outbound = outbound,
                  pair.outbound === outbound, !pair.connected else { return }
            self.connectNext(pair, addresses: addresses)
        }
    }

    /// The first of `addresses` did not answer.
    private func connectNext(_ pair: Pair, addresses: ArraySlice<String>) {
        pair.outbound?.stateUpdateHandler = nil
        pair.outbound?.cancel()
        pair.outbound = nil
        if let address = addresses.first { targets.failed(address) }
        connect(pair, addresses: addresses.dropFirst())
    }

    /// Sends the ClientHello on, then every byte both ways.
    private func splice(_ pair: Pair, _ outbound: NWConnection) {
        pair.connected = true
        pair.activity.record()
        // A slow first reply affects only the next connection. The current
        // stream continues, and no part of it is replayed by the relay.
        queue.asyncAfter(deadline: .now() + ApiRelay.connectTimeout) { [weak self, weak pair] in
            guard let self = self, let pair = pair, !pair.closed, let address = pair.awaitingReply else { return }
            self.targets.failed(address)
        }
        let hello = Data(pair.greeting.dropFirst(ApiRelayGreeting.tokenBytes))
        pair.greeting = []
        outbound.send(content: hello, completion: .contentProcessed { [weak self, weak pair] error in
            guard let self = self, let pair = pair, !pair.closed else { return }
            if error != nil {
                self.close(pair)
            } else {
                self.pump(from: pair.inbound, to: outbound, pair: pair, inbound: true)
            }
        })
        pump(from: outbound, to: pair.inbound, pair: pair, inbound: false)
    }

    private func pump(from source: NWConnection, to destination: NWConnection, pair: Pair, inbound: Bool) {
        source.receive(minimumIncompleteLength: 1, maximumLength: ApiRelay.chunk) {
            [weak self, weak pair] data, _, isComplete, error in
            guard let self = self, let pair = pair, !pair.closed else { return }
            if let data = data, !data.isEmpty {
                if !inbound, let address = pair.awaitingReply {
                    pair.awaitingReply = nil
                    self.targets.answered(address)
                }
                pair.activity.record()
                destination.send(content: data, completion: .contentProcessed { [weak self, weak pair] sendError in
                    guard let self = self, let pair = pair else { return }
                    if sendError != nil {
                        self.close(pair)
                    } else if !isComplete && error == nil {
                        self.pump(from: source, to: destination, pair: pair, inbound: inbound)
                    }
                })
            } else if !isComplete && error == nil {
                self.pump(from: source, to: destination, pair: pair, inbound: inbound)
            }
            if error != nil || (!inbound && isComplete && pair.awaitingReply != nil) {
                self.close(pair)
                return
            }
            if isComplete {
                // Propagate the half-close, then finish once both sides did.
                destination.send(content: nil, contentContext: .finalMessage, isComplete: true,
                                 completion: .contentProcessed { _ in })
                if inbound { pair.inboundFinished = true } else { pair.outboundFinished = true }
                if pair.inboundFinished && pair.outboundFinished { self.close(pair) }
            }
        }
    }

    private func close(_ pair: Pair) {
        guard !pair.closed else { return }
        pair.closed = true
        if let address = pair.awaitingReply { targets.failed(address) }
        pair.inbound.stateUpdateHandler = nil
        pair.outbound?.stateUpdateHandler = nil
        pair.inbound.cancel()
        pair.outbound?.cancel()
        pair.outbound = nil
        pairs.removeValue(forKey: ObjectIdentifier(pair))
        waiting.removeAll { $0 === pair }
    }

    private func startSweep() {
        guard sweepTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            for pair in Array(self.pairs.values) where pair.activity.idle {
                self.close(pair)
            }
        }
        sweepTimer = timer
        timer.resume()
    }
}

/// Numeric address text to a Network.framework host.
enum IPAddressParser {
    static func address(_ text: String) -> Network.NWEndpoint.Host? {
        if let v4 = IPv4Address(text) { return .ipv4(v4) }
        if let v6 = IPv6Address(text) { return .ipv6(v6) }
        return nil
    }
}
