// SPDX-License-Identifier: MPL-2.0
//
// Loopback API relay (wireguard-channel spec 14.11). While the kill switch
// blocks everything (standby or connecting), the application still has to
// reach the control plane. It connects to 127.0.0.1:<port>; each accepted
// connection is spliced, byte for byte, to one of the addresses of
// api.fuzevpn.com that the provider resolved itself, on port 443, through
// the physical interface. TLS stays end to end between the application and
// the API (certificate and host name checked by the application); the relay
// sees ciphertext only and cannot be pointed anywhere else.

import Foundation
import os
import Network

final class ApiRelay {
    private static let maximumPairs = 16
    private static let idleTimeout: TimeInterval = 60
    private static let chunk = 65536
    private static let apiPort: Network.NWEndpoint.Port = 443

    private final class Pair {
        let inbound: NWConnection
        var outbound: NWConnection?
        var lastActivity = Date()
        var closed = false
        var inboundFinished = false
        var outboundFinished = false

        init(inbound: NWConnection) {
            self.inbound = inbound
        }
    }

    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.relay")
    private let physicalInterface: () -> NWInterface?
    private var listener: NWListener?
    private var port: UInt16 = 0
    private var active = false
    private var targets: [String] = []
    private var pairs: [ObjectIdentifier: Pair] = [:]
    private var sweepTimer: DispatchSourceTimer?

    init(physicalInterface: @escaping () -> NWInterface?) {
        self.physicalInterface = physicalInterface
    }

    /// Loopback port while the relay accepts connections, else nil.
    var activePort: Int? {
        queue.sync { active && port != 0 ? Int(port) : nil }
    }

    /// Starts (or keeps) the relay toward `addresses` (numeric IPs). The port
    /// is stable for the life of the provider. Returns the port, or nil.
    func activate(addresses: [String], timeout: TimeInterval = 3) -> UInt16? {
        let numeric = addresses.filter { IpPrefix.parseHost($0) != nil }
        guard !numeric.isEmpty else { return nil }
        let ready = DispatchSemaphore(value: 0)
        var needsWait = false
        queue.sync {
            targets = numeric
            active = true
            if listener == nil {
                needsWait = startListener(ready)
            }
            startSweep()
        }
        if needsWait && ready.wait(timeout: .now() + timeout) == .timedOut {
            TunnelLog.relay.error("relay listener_timeout")
        }
        return queue.sync { () -> UInt16? in
            guard active, port != 0 else { return nil }
            return port
        }
    }

    /// Stops accepting and closes every relayed connection. The listener (and
    /// its port) stays for a later activation unless `release` is true.
    func deactivate(release: Bool = false) {
        queue.sync {
            active = false
            targets = []
            for pair in Array(pairs.values) { close(pair) }
            pairs.removeAll()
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
        guard active, !targets.isEmpty, pairs.count < ApiRelay.maximumPairs,
              ApiRelay.isLoopback(connection.currentPath?.remoteEndpoint ?? connection.endpoint) else {
            connection.cancel()
            return
        }
        let pair = Pair(inbound: connection)
        pairs[ObjectIdentifier(pair)] = pair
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
        connect(pair, targetIndex: 0)
    }

    private func connect(_ pair: Pair, targetIndex: Int) {
        guard !pair.closed, active, targetIndex < targets.count,
              let address = IPAddressParser.address(targets[targetIndex]) else {
            close(pair)
            return
        }
        let parameters = NWParameters.tcp
        if let interface = physicalInterface() {
            parameters.requiredInterface = interface
        }
        parameters.prohibitedInterfaceTypes = [.loopback]
        let outbound = NWConnection(host: address, port: ApiRelay.apiPort, using: parameters)
        pair.outbound = outbound
        var started = false
        outbound.stateUpdateHandler = { [weak self, weak pair] state in
            guard let self = self, let pair = pair, pair.outbound === outbound else { return }
            switch state {
            case .ready:
                if !started {
                    started = true
                    pair.lastActivity = Date()
                    self.pump(from: pair.inbound, to: outbound, pair: pair, inbound: true)
                    self.pump(from: outbound, to: pair.inbound, pair: pair, inbound: false)
                }
            case .waiting, .failed:
                if started {
                    self.close(pair)
                } else {
                    // Next address of the API, if any.
                    outbound.stateUpdateHandler = nil
                    outbound.cancel()
                    pair.outbound = nil
                    self.connect(pair, targetIndex: targetIndex + 1)
                }
            case .cancelled:
                if started { self.close(pair) }
            default:
                break
            }
        }
        outbound.start(queue: queue)
    }

    private func pump(from source: NWConnection, to destination: NWConnection, pair: Pair, inbound: Bool) {
        source.receive(minimumIncompleteLength: 1, maximumLength: ApiRelay.chunk) {
            [weak self, weak pair] data, _, isComplete, error in
            guard let self = self, let pair = pair, !pair.closed else { return }
            if let data = data, !data.isEmpty {
                pair.lastActivity = Date()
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
            if error != nil {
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
        pair.inbound.stateUpdateHandler = nil
        pair.outbound?.stateUpdateHandler = nil
        pair.inbound.cancel()
        pair.outbound?.cancel()
        pair.outbound = nil
        pairs.removeValue(forKey: ObjectIdentifier(pair))
    }

    private func startSweep() {
        guard sweepTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            let limit = Date().addingTimeInterval(-ApiRelay.idleTimeout)
            for pair in Array(self.pairs.values) where pair.lastActivity < limit {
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
