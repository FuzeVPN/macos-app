// SPDX-License-Identifier: MPL-2.0
//
// `session.snapshot`: the passive, read-only runtime report of the session
// (store-diagnostics spec 4.3, the macOS counterpart of the Windows
// EncodeSnapshot). It reads the provider state, the engine controller's
// fragment, the utun addresses and the system's primary interface and
// resolvers; it never probes, reconnects or repairs. Only closed-set values
// and numbers leave the extension: no address, key or error text.

import Darwin
import Foundation
import NetworkExtension
import SystemConfiguration

/// What the checks of the report conclude from the observations of the
/// provider.
enum SessionCheck: String {
    case passed
    case failed
    case skipped
    case unknown

    /// The tunnel, and whether its server still answers. The application
    /// counts the session as connected on the same terms: an OpenVPN session
    /// unless Core says otherwise, the WireGuard family once its peer answers.
    static func connection(owner: TunnelOwner, tunnel: Bool, peerHealthy: Bool?) -> SessionCheck {
        guard tunnel else { return owner == .none ? .skipped : .failed }
        guard let healthy = peerHealthy else { return owner.isWireGuardFamily ? .unknown : .passed }
        return healthy ? .passed : .failed
    }

    /// The system's primary IPv4 interface `primary` is the tunnel's. An
    /// include policy routes only its ranges, which this check cannot see.
    static func routing(primary: String?, tunnel: String?, includeSplit: Bool) -> SessionCheck {
        if includeSplit { return .skipped }
        guard let primary = primary, let tunnel = tunnel else { return .unknown }
        return primary == tunnel ? .passed : .failed
    }

    /// The main resolvers `system` of macOS include every tunnel resolver.
    /// With an include policy the tunnel is not the primary interface: macOS
    /// may keep its resolvers beside the main ones, which proves nothing.
    static func dns(expected: [String], system: [String]?, includeSplit: Bool) -> SessionCheck {
        guard !expected.isEmpty else { return .failed }
        guard let system = system else { return .unknown }
        let configured = system.compactMap { IpPrefix.parseHost($0) }
        for text in expected {
            guard let wanted = IpPrefix.parseHost(text) else { return .unknown }
            if !configured.contains(where: { $0.ipv6 == wanted.ipv6 && $0.bytes == wanted.bytes }) {
                return includeSplit ? .skipped : .failed
            }
        }
        return .passed
    }

    /// Full tunnels must be the primary route and provide the main resolvers.
    /// In include mode macOS can legitimately skip both checks. IPv6 is
    /// optional in either mode, but a failed observation is never a pass.
    static func configuration(ipv4: SessionCheck, ipv6: SessionCheck, routing: SessionCheck, dns: SessionCheck,
                              hasResolvers: Bool, includeSplit: Bool) -> SessionCheck {
        if [ipv4, ipv6, routing, dns].contains(.failed) { return .failed }
        guard ipv4 == .passed, ipv6 == .passed || ipv6 == .skipped, hasResolvers,
              routing == .passed || (includeSplit && routing == .skipped),
              dns == .passed || (includeSplit && dns == .skipped) else { return .unknown }
        return .passed
    }
}

extension PacketTunnelProvider {
    /// Report vocabularies (lib/core/diagnostics_models.dart).
    private static let reportStages: Set<String> = [
        "unknown", "startup", "storage", "authentication", "api_request", "api_response",
        "enrollment", "profile_create", "profile_revoke", "certificate", "certificate_renewal",
        "driver_check", "service_start", "tunnel_start", "handshake", "adapter_create",
        "addresses_apply", "routes_apply", "dns_apply", "mtu_apply", "postconditions",
        "proxy_configuration", "guard_verify", "webrtc_check", "network_check", "disconnect",
        "cleanup", "recovery", "repair", "completed",
    ]
    private static let cleanupStates: Set<String> = ["not_requested", "pending", "completed", "failed", "unknown"]
    private static let recoveryStates: Set<String> = ["none", "pending", "retrying", "succeeded", "failed", "unknown"]
    private static let certificateStates: Set<String> = [
        "missing", "valid", "expiring", "renewing", "expired", "revoked", "unknown",
    ]
    private static let checkIds: Set<String> = [
        "unknown", "api_reachability", "service_availability", "driver_availability", "secure_storage",
        "tunnel_configuration", "tunnel_connection", "handshake", "routing", "dns", "ipv4", "ipv6",
        "kill_switch", "webrtc", "proxy_settings", "certificate", "cleanup", "connectivity", "permissions",
    ]
    private static let checkResults: Set<String> = ["passed", "failed", "skipped", "unknown"]
    private static let maximumDurationMs: Int64 = 604_800_000
    private static let maximumBytes: Int64 = 9_007_199_254_740_991
    private static let maximumChecks = 64

    // Called with stateLock held. A handover can already have replaced the
    // engine before the successful request records its new owner.
    private var diagnosticTarget: SessionMutation? {
        stopping || pendingTakeovers > 0 || connectInFlight || replayInFlight ? nil : mutationTarget
    }

    func sessionSnapshot(requester: String?) -> JSONValue? {
        stateLock.lock()
        let target = diagnosticTarget
        let generation = planInForce.generation
        let currentOwner = owner
        let currentPhase = phase
        let running = engineRunning
        let healthy = peerHealthy
        let protection = options.current
        let applied = confirmedProtection(protection)
        let plan = planInForce.plan
        stateLock.unlock()
        let dns = plan?.dnsServers ?? []
        let ipv4 = plan?.ipv4.map { [$0.address] } ?? []
        let ipv6 = plan?.ipv6.map { [$0.address] } ?? []
        let killSwitchHeld = applied?.killSwitchVerified == true
        let controller: EngineController? = currentOwner == .openvpn ? openVpn :
            currentOwner == .none ? nil : wireGuard
        let fragment = controller?.diagnosticSnapshot() ?? [:]
        let tunnel = currentPhase == .tunnel && running

        // Runtime. The version-1 report cannot name AmneziaWG.
        var protocolName = "unknown"
        if let text = fragment["protocol"]?.stringValue, ["unknown", "wireguard", "openvpn"].contains(text) {
            protocolName = text
        } else if currentOwner == .openvpn {
            protocolName = "openvpn"
        } else if currentOwner == .wireguard || currentOwner == .stealth {
            protocolName = "wireguard"
        }
        let runtime: [String: JSONValue] = [
            "presence": .string("present"),
            "cleanup_eligible": .bool(false),
            "protocol": .string(protocolName),
        ]

        // Snapshot fields.
        var snapshot: [String: JSONValue] = [
            "kill_switch_requested": .bool(protection.killSwitch),
            "kill_switch_verified": .bool(killSwitchHeld),
        ]
        if let applied = applied {
            snapshot["traffic_blocked"] = .bool(applied.blocksTraffic(phase: currentPhase))
        }
        if let stage = fragment["phase"]?.stringValue, PacketTunnelProvider.reportStages.contains(stage) {
            snapshot["phase"] = .string(stage)
        } else {
            snapshot["phase"] = .string(tunnel ? "completed" : "unknown")
        }
        var cleanup = fragment["cleanup_state"]?.stringValue ?? "not_requested"
        if !PacketTunnelProvider.cleanupStates.contains(cleanup) { cleanup = "unknown" }
        // The session still holds its protection: a finished engine cleanup
        // is not a completed one until the session ends (EncodeSnapshot).
        if cleanup == "completed" { cleanup = "pending" }
        snapshot["cleanup_state"] = .string(cleanup)
        for key in ["freshness_ms", "connection_duration_ms", "handshake_age_ms"] {
            if let value = fragment[key]?.intValue, value >= 0, value <= PacketTunnelProvider.maximumDurationMs {
                snapshot[key] = .int(value)
            }
        }
        for key in ["bytes_sent", "bytes_received"] {
            if let value = fragment[key]?.intValue, value >= 0, value <= PacketTunnelProvider.maximumBytes {
                snapshot[key] = .int(value)
            }
        }
        if let value = fragment["reconnect_count"]?.intValue, value >= 0, value <= 1_000_000 {
            snapshot["reconnect_count"] = .int(value)
        }
        if let value = fragment["recovery_state"]?.stringValue, PacketTunnelProvider.recoveryStates.contains(value) {
            snapshot["recovery_state"] = .string(value)
        }
        if let value = fragment["certificate_state"]?.stringValue,
           PacketTunnelProvider.certificateStates.contains(value) {
            snapshot["certificate_state"] = .string(value)
        }

        // Tunnel addresses actually configured (placeholders excluded).
        let tunnelIpv4 = tunnel ? ipv4.filter { $0 != RoutePlanner.standbyIpv4Address } : []
        let tunnelIpv6 = tunnel ? ipv6.filter { $0 != RoutePlanner.standbyIpv6Address } : []
        var families: [JSONValue] = []
        if !tunnelIpv4.isEmpty { families.append(.string("ipv4")) }
        if !tunnelIpv6.isEmpty { families.append(.string("ipv6")) }
        if !families.isEmpty { snapshot["ip_families"] = .array(families) }

        // Checks.
        var checks: [(String, SessionCheck)] = []
        checks.append(("service_availability", SessionCheck.passed))
        let killSwitch: SessionCheck
        if protection.killSwitch {
            killSwitch = killSwitchHeld ? .passed : plan == nil ? .unknown : .failed
        } else {
            killSwitch = .skipped
        }
        checks.append(("kill_switch", killSwitch))
        checks.append(("tunnel_connection",
                       SessionCheck.connection(owner: currentOwner, tunnel: tunnel, peerHealthy: healthy)))
        checks.append(("cleanup", SessionCheck.skipped))
        if snapshot["handshake_age_ms"] != nil { checks.append(("handshake", SessionCheck.passed)) }
        if tunnel && plan != nil {
            let utunName = utunInterfaceName()
            let present = utunName.flatMap { PacketTunnelProvider.interfaceAddresses($0) }
            let ipv4Result = PacketTunnelProvider.addressCheck(expected: tunnelIpv4, present: present)
            var ipv6Result = SessionCheck.skipped
            if !protection.ipv4Only && !tunnelIpv6.isEmpty {
                ipv6Result = PacketTunnelProvider.addressCheck(expected: tunnelIpv6, present: present)
            }
            let includeSplit = protection.split.mode == .include
            let routing = SessionCheck.routing(
                primary: PacketTunnelProvider.dynamicStoreValue("State:/Network/Global/IPv4")?["PrimaryInterface"]
                    as? String,
                tunnel: utunName, includeSplit: includeSplit)
            let dnsResult = SessionCheck.dns(
                expected: dns,
                system: PacketTunnelProvider.dynamicStoreValue("State:/Network/Global/DNS")?["ServerAddresses"]
                    as? [String],
                includeSplit: includeSplit)
            checks.append(("tunnel_configuration", SessionCheck.configuration(
                ipv4: ipv4Result, ipv6: ipv6Result, routing: routing, dns: dnsResult,
                hasResolvers: !dns.isEmpty, includeSplit: includeSplit)))
            checks.append(("ipv4", ipv4Result))
            checks.append(("ipv6", ipv6Result))
            checks.append(("routing", routing))
            checks.append(("dns", dnsResult))
        } else {
            for id in ["tunnel_configuration", "ipv4", "ipv6", "routing", "dns"] {
                checks.append((id, tunnel ? .unknown : .skipped))
            }
        }
        let driver: SessionCheck = utunFileDescriptor() != nil ? .passed : .failed
        checks.append(("driver_availability", driver))
        checks.append(("permissions", SessionCheck.passed))

        // The controller's own checks replace the provider's for the same id.
        var encoded: [String: JSONValue] = [:]
        var order: [String] = []
        for (id, result) in checks where encoded[id] == nil {
            encoded[id] = .object(["id": .string(id), "result": .string(result.rawValue)])
            order.append(id)
        }
        for item in fragment["checks"]?.arrayValue ?? [] {
            guard let entry = item.objectValue, let id = entry["id"]?.stringValue,
                  PacketTunnelProvider.checkIds.contains(id),
                  let result = entry["result"]?.stringValue, PacketTunnelProvider.checkResults.contains(result) else {
                continue
            }
            var kept: [String: JSONValue] = ["id": .string(id), "result": .string(result)]
            if let duration = entry["duration_ms"]?.intValue, duration >= 0,
               duration <= PacketTunnelProvider.maximumDurationMs {
                kept["duration_ms"] = .int(duration)
            }
            if encoded[id] == nil { order.append(id) }
            encoded[id] = .object(kept)
        }
        let list = order.prefix(PacketTunnelProvider.maximumChecks).compactMap { encoded[$0] }

        stateLock.lock()
        let stable = !stopping && generation == planInForce.generation &&
            currentOwner == owner && currentPhase == phase && running == engineRunning &&
            healthy == peerHealthy && protection == options.current && applied == confirmedProtection(protection)
        let other = SessionMutation.otherDesktop(requester, before: target, after: diagnosticTarget)
        stateLock.unlock()
        guard stable else { return nil }
        if other != false {
            snapshot.removeValue(forKey: "bytes_sent")
            snapshot.removeValue(forKey: "bytes_received")
        }
        var result: [String: JSONValue] = [
            // IPC v1 also covers older providers that derived these checks
            // from the requested settings alone. Keep this proof out of the report.
            "planAcknowledged": .bool(applied != nil),
            "runtime": .object(runtime),
            "snapshot": .object(snapshot),
            "checks": .array(list),
        ]
        if let other = other { result["otherDesktop"] = .bool(other) }
        return .object(result)
    }

    // MARK: Observations

    /// Numeric addresses carried by interface `name` (getifaddrs).
    private static func interfaceAddresses(_ name: String) -> [IpPrefix]? {
        var result: [IpPrefix] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }
        var cursor = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            guard let raw = entry.pointee.ifa_name, String(cString: raw) == name,
                  let address = entry.pointee.ifa_addr else { continue }
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(address.pointee.sa_len)
            guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else {
                return nil
            }
            var text = String(cString: host)
            if let zone = text.firstIndex(of: "%") { text = String(text[text.startIndex..<zone]) }
            guard let parsed = IpPrefix.parseHost(text) else { return nil }
            result.append(parsed)
        }
        return result
    }

    static func addressCheck(expected: [String], present: [IpPrefix]?) -> SessionCheck {
        guard !expected.isEmpty else { return .skipped }
        guard let present = present else { return .unknown }
        for text in expected {
            guard let wanted = IpPrefix.parseHost(text) else { return .unknown }
            if !present.contains(where: { $0.ipv6 == wanted.ipv6 && $0.bytes == wanted.bytes }) { return .failed }
        }
        return .passed
    }

    private static func dynamicStoreValue(_ key: String) -> [String: Any]? {
        guard let store = SCDynamicStoreCreate(nil, "com.fuzevpn.app.tunnel.diagnostics" as CFString, nil, nil) else {
            return nil
        }
        return SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
    }
}
