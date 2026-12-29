// SPDX-License-Identifier: MPL-2.0
//
// Thin Swift wrappers over the C API of the Go engine (macos/engine,
// fuzeengine.h, go-engine spec section 4). Every profile buffer handed to
// the engine is zeroed as soon as the call returns; the engine copies what
// it needs. No function here formats an address, a key or a profile.

import Foundation
import os

/// Loggers of the extension. Messages carry fixed identifiers only.
enum TunnelLog {
    static let subsystem = "com.fuzevpn.mac.tunnel"
    static let provider = Logger(subsystem: subsystem, category: "provider")
    static let engine = Logger(subsystem: subsystem, category: "engine")
    static let wireguard = Logger(subsystem: subsystem, category: "wireguard")
    static let relay = Logger(subsystem: subsystem, category: "relay")
}

/// Return codes of the engine. Declared here instead of importing the
/// header macros so that the parenthesized negative values never depend on
/// how the Clang importer treats them.
enum FuzeCode {
    static let ok: Int32 = 0
    static let invalidConfig: Int32 = -1
    static let engineConfig: Int32 = -2
    static let tun: Int32 = -3
    static let engineStart: Int32 = -4
    static let engineStopped: Int32 = -5
    static let engineStats: Int32 = -6
    static let network: Int32 = -7
    static let busy: Int32 = -8
    static let unknownHandle: Int32 = -9
    static let exhausted: Int32 = -10

    /// Windows diagnostic spelling of a code (go-engine spec 4.3).
    static func name(_ code: Int32) -> String {
        switch code {
        case ok: return "ok"
        case invalidConfig: return "invalid_config"
        case engineConfig: return "engine_config"
        case tun: return "adapter_create"
        case engineStart: return "engine_start"
        case engineStopped: return "engine_stopped"
        case engineStats: return "engine_stats"
        case network: return "network"
        case busy: return "busy"
        case unknownHandle: return "unknown_handle"
        case exhausted: return "exhausted"
        default: return "unknown"
        }
    }
}

/// One status sample of the running tunnel (`fuze_tunnel_status`).
struct EngineStatus: Equatable {
    var lastHandshakeUnixSeconds: Int64
    var rxBytes: UInt64
    var txBytes: UInt64
    var probePassed: Bool
    var stoppedCode: Int32
    /// Sends the system refused, which `txBytes` does not count.
    var refusedSends: UInt64
    /// Fraction of the handshake timestamp. Two handshakes can share a second.
    var lastHandshakeNanoseconds: UInt32 = 0
    /// Decrypted IP packets, excluding handshakes and empty keepalives.
    var receivedIPPackets: UInt64 = 0

    /// Handshake time as the unsigned value Windows compares (0 = none).
    var handshake: UInt64 {
        lastHandshakeUnixSeconds > 0 ? UInt64(lastHandshakeUnixSeconds) : 0
    }
}

enum SecureMemory {
    /// Zeroes a byte buffer, then empties it. The buffer is released through
    /// the Swift runtime afterwards, which the optimizer cannot see through,
    /// so the zeroing is not removed as a dead store. (memset_s is not
    /// imported into Swift: the SDK declares it only under
    /// __STDC_WANT_LIB_EXT1__.)
    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            _ = memset(base, 0, raw.count)
        }
        bytes.removeAll(keepingCapacity: false)
    }

    /// Zeroes a Data value in place, then empties it.
    static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.resetBytes(in: 0..<data.count)
        data.removeAll(keepingCapacity: false)
    }
}

/// Converts the C string handed to the log callback. Accepts both the
/// optional and the non-optional import of the pointer.
private func engineLogText(_ code: UnsafePointer<CChar>?) -> String? {
    guard let code = code else { return nil }
    // Engine codes are short fixed ASCII identifiers. Anything else is
    // replaced so that no dynamic text can reach the unified log.
    let text = String(cString: code)
    guard !text.isEmpty, text.utf8.count <= 64, text.utf8.allSatisfy(isEngineCodeByte) else {
        return "engine_log_rejected"
    }
    return text
}

private func recordEngineLog(level: Int32, code: String) {
    switch level {
    case 3:
        TunnelLog.engine.error("engine \(code, privacy: .public)")
    case 2:
        TunnelLog.engine.warning("engine \(code, privacy: .public)")
    case 1:
        TunnelLog.engine.info("engine \(code, privacy: .public)")
    default:
        TunnelLog.engine.debug("engine \(code, privacy: .public)")
    }
}

/// C-convention log sink. It captures nothing, never blocks and never calls
/// back into the engine (go-engine spec 4.4).
private let fuzeEngineLogSink: fuze_log_fn = { _, level, code in
    guard let text = engineLogText(code) else { return }
    recordEngineLog(level: level, code: text)
}

/// Swift entry points of the engine. All functions are thread-safe; the
/// start and stop functions are bounded but may block briefly, so they are
/// never called on the main queue.
enum FuzeEngine {
    /// Largest profile the engine accepts (Windows `maxConfigSize`).
    static let maximumProfileBytes = 65536

    private static let loggerOnce: Void = {
        fuze_set_logger(nil, fuzeEngineLogSink)
    }()

    /// Installs the log sink once per process, before any other call.
    static func installLogger() {
        _ = loggerOnce
    }

    /// Engine description (`fuze_engine_info`), or nil when unreadable.
    static func info() -> [String: JSONValue]? {
        guard let pointer = fuze_engine_info() else { return nil }
        defer { fuze_free(pointer) }
        let text = String(cString: pointer)
        guard let data = text.data(using: .utf8),
              let value = try? JSONDecoder().decode(JSONValue.self, from: data) else {
            return nil
        }
        return value.objectValue
    }

    /// Runs `body` with the profile bytes, then wipes them whatever happens.
    private static func withProfile(
        _ profile: inout [UInt8],
        _ body: (UnsafeMutablePointer<UInt8>, Int) -> Int32
    ) -> Int32 {
        defer { SecureMemory.wipe(&profile) }
        guard !profile.isEmpty, profile.count <= maximumProfileBytes else {
            return FuzeCode.invalidConfig
        }
        return profile.withUnsafeMutableBufferPointer { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return FuzeCode.invalidConfig }
            return body(base, buffer.count)
        }
    }

    /// Starts AmneziaWG on the utun descriptor. Handle >= 0 or a FuzeCode.
    /// `boundInterface` is the physical interface (0: none known), until
    /// pathChanged replaces it.
    static func startAmneziaWg(fileDescriptor: Int32, profile: inout [UInt8], boundInterface: UInt32) -> Int32 {
        withProfile(&profile) { base, count in
            fuze_awg_start(fileDescriptor, base, count, boundInterface)
        }
    }

    /// The same for plain WireGuard.
    static func startWireGuard(fileDescriptor: Int32, profile: inout [UInt8], boundInterface: UInt32) -> Int32 {
        withProfile(&profile) { base, count in
            fuze_wg_start(fileDescriptor, base, count, boundInterface)
        }
    }

    /// One status sample, or the engine code when none is available.
    static func status(_ handle: Int32) -> Result<EngineStatus, EngineCallError> {
        var raw = fuze_tunnel_status()
        let code = fuze_tunnel_status_get(handle, &raw)
        guard code == FuzeCode.ok else { return .failure(EngineCallError(code: code)) }
        return .success(EngineStatus(
            lastHandshakeUnixSeconds: raw.last_handshake_unix_sec,
            rxBytes: raw.rx_bytes,
            txBytes: raw.tx_bytes,
            probePassed: raw.probe_passed == 1,
            stoppedCode: raw.stopped_code,
            refusedSends: raw.refused_sends,
            lastHandshakeNanoseconds: raw.last_handshake_nsec,
            receivedIPPackets: raw.received_ip_packets
        ))
    }

    /// Sends the fixed solicitation queries through the tunnel.
    static func solicit(_ handle: Int32) {
        _ = fuze_tunnel_solicit(handle)
    }

    /// Longest wait of one DNS exchange (`fuze_tunnel_dns_exchange`).
    static let maximumDnsExchangeMs: UInt64 = 5000

    /// One DNS question to a profile resolver through the tunnel itself
    /// (the provider's own sockets cannot enter it). Blocks until the reply
    /// or `deadline` (monotonic ms, at most 5 s away): never on the main
    /// queue. nil without a reply.
    static func dnsExchange(_ handle: Int32, resolver: String, query: [UInt8], deadline: UInt64) -> [UInt8]? {
        let now = MonotonicClock.nowMs()
        guard deadline > now, query.count >= 12, query.count <= 512 else { return nil }
        let timeout = UInt32(min(deadline - now, maximumDnsExchangeMs))
        var reply = [UInt8](repeating: 0, count: BootstrapDNS.maximumResponse)
        let length = resolver.withCString { resolverText -> Int32 in
            query.withUnsafeBufferPointer { message -> Int32 in
                reply.withUnsafeMutableBufferPointer { buffer -> Int32 in
                    guard let messageBase = message.baseAddress, let replyBase = buffer.baseAddress else {
                        return FuzeCode.invalidConfig
                    }
                    return fuze_tunnel_dns_exchange(handle, resolverText, messageBase, message.count,
                                                    replyBase, buffer.count, timeout)
                }
            }
        }
        guard length > 0, Int(length) <= reply.count else { return nil }
        return Array(reply[0..<Int(length)])
    }

    /// Opens the tunnel's sockets again after a network change.
    /// `boundInterface` is the physical interface (0: none known).
    static func pathChanged(_ handle: Int32, boundInterface: UInt32) {
        _ = fuze_tunnel_path_changed(handle, boundInterface)
    }

    /// Wake requests a new handshake, subject to the five-second minimum
    /// between initiations. The engine first expires a session too old by
    /// the wall clock, since the device clock pauses during sleep.
    static func systemWoke(_ handle: Int32, boundInterface: UInt32) {
        _ = fuze_tunnel_woke(handle, boundInterface)
    }

    /// Stops a tunnel handle (idempotent).
    static func stopTunnel(_ handle: Int32) {
        fuze_tunnel_stop(handle)
    }

    /// Starts the Stealth relay. Returns the handle (>= 0) and the loopback
    /// UDP port, or a FuzeCode and 0. `boundInterface` pins the entry
    /// connections (0: not pinned) until stealthPathChanged replaces it.
    static func startStealth(profile: inout [UInt8], boundInterface: UInt32) -> (code: Int32, port: UInt16) {
        var port: UInt16 = 0
        let code = withProfile(&profile) { base, count in
            fuze_stealth_start(base, count, boundInterface, &port)
        }
        return (code, code >= 0 ? port : 0)
    }

    /// After a path change or a wake: pins the relay's next entry connections
    /// to `boundInterface` (0: not pinned) and closes the open ones, so that
    /// the relay redials its entry over the new path. The relay never stops
    /// by itself: its failures show as missing tunnel traffic.
    static func stealthPathChanged(_ handle: Int32, boundInterface: UInt32) {
        _ = fuze_stealth_path_changed(handle, boundInterface)
    }

    /// Stops the Stealth relay (idempotent).
    static func stopStealth(_ handle: Int32) {
        fuze_stealth_stop(handle)
    }

    // MARK: Split-tunnel domains (fuze_split_*, used by SplitDomainRoutes)

    /// Result of a batch of routes (`FUZE_SPLIT_*`).
    enum SplitResult: Int32 {
        case failed = 0
        case routed = 1
        case unchanged = 2
    }

    /// Longest wait of `splitNext`.
    static let maximumSplitWaitMs: UInt32 = 5000
    /// Room for any batch of `splitNext`.
    private static let splitBatchBytes = 10368
    /// Room for any packet of `splitTake`.
    static let maximumPacketBytes = 65535

    /// One batch of `splitNext`: addresses to route, and replacement
    /// candidates in the order to use if room is needed.
    struct SplitBatch {
        var added: [String] = []
        var dropped: [String] = []
    }

    /// Opens the gate of the split-tunnel domains in the place of the
    /// previous one. Handle >= 0 or a FuzeCode.
    static func splitOpen(_ configuration: [UInt8]) -> Int32 {
        configuration.withUnsafeBufferPointer { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return FuzeCode.invalidConfig }
            return fuze_split_open(base, buffer.count)
        }
    }

    /// Tells the gate that the provider routes `address`: before these
    /// settings in include mode, once they are in force in exclude mode.
    @discardableResult
    static func splitRoute(_ handle: Int32, address: String) -> Bool {
        address.withCString { fuze_split_route(handle, $0) == FuzeCode.ok }
    }

    /// Exclude mode: waits (at most 5 s) for addresses to route; empty when
    /// none came or when `splitTake` has packets, nil once the gate is closed.
    static func splitNext(_ handle: Int32) -> SplitBatch? {
        var text = [UInt8](repeating: 0, count: splitBatchBytes)
        let length = text.withUnsafeMutableBufferPointer { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return FuzeCode.invalidConfig }
            return fuze_split_next(handle, base, buffer.count, maximumSplitWaitMs)
        }
        guard length >= 0, Int(length) <= text.count else { return nil }
        var batch = SplitBatch()
        for line in String(decoding: text[0..<Int(length)], as: UTF8.self).split(separator: "\n") {
            if line.hasPrefix("-") {
                batch.dropped.append(String(line.dropFirst()))
            } else {
                batch.added.append(String(line))
            }
        }
        return batch
    }

    /// Commits or cancels include reservations, or ends the last exclude
    /// batch of `splitNext` and lets its answers go.
    static func splitDone(_ handle: Int32, result: SplitResult) {
        _ = fuze_split_done(handle, result.rawValue)
    }

    /// The next packet the gate hands over (OpenVPN only), or nil. `buffer`
    /// holds `maximumPacketBytes`.
    static func splitTake(_ handle: Int32, buffer: inout [UInt8]) -> Data? {
        let length = buffer.withUnsafeMutableBufferPointer { packet -> Int32 in
            guard let base = packet.baseAddress else { return FuzeCode.invalidConfig }
            return fuze_split_take(handle, base, packet.count)
        }
        guard length > 0, Int(length) <= buffer.count else { return nil }
        return Data(buffer[0..<Int(length)])
    }

    /// Closes the gate (idempotent).
    static func splitClose(_ handle: Int32) {
        fuze_split_close(handle)
    }

    /// Stops every engine instance and closes the split gate (provider
    /// teardown safety net).
    static func stopAll() {
        fuze_stop_all()
    }
}

/// An engine call that returned a FuzeCode instead of a value.
struct EngineCallError: Error, Equatable {
    var code: Int32
}

/// [A-Za-z0-9_.-], the alphabet of engine log codes.
private func isEngineCodeByte(_ byte: UInt8) -> Bool {
    switch byte {
    case 0x61...0x7a, 0x41...0x5a, 0x30...0x39, 0x5f, 0x2e, 0x2d:
        return true
    default:
        return false
    }
}
