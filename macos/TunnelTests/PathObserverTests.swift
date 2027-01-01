// SPDX-License-Identifier: MPL-2.0
//
// The choice of the physical interface, and the changes of its network that
// end the connections of the extension: another network on the same interface
// (PathObserver).

import Foundation
import Network
import XCTest

final class PathObserverTests: XCTestCase {
    private typealias Addressing = PathObserver.Addressing

    private func addressing(_ store: [String: [String: Any]], of interface: String) -> Addressing {
        PathObserver.addressing(interfaceName: interface, keys: { pattern in
            store.keys.filter { $0.range(of: "^" + pattern + "$", options: .regularExpression) != nil }
        }, value: { store[$0] })
    }

    func testTheAddressesOfThePhysicalInterfaceAreRead() {
        let store: [String: [String: Any]] = [
            "State:/Network/Interface/en0/IPv4": ["Addresses": ["192.168.1.23", "169.254.7.7"]],
            "State:/Network/Interface/en0/IPv6": [
                "Addresses": ["fe80::1c2b", "2001:db8::10", "2001:db8::77", "2001:db8:1::10"],
                "Flags": [0, 1088, 192, 1104],
            ],
            "State:/Network/Interface/utun4/IPv4": ["Addresses": ["10.66.0.2"]],
            "State:/Network/Service/A/IPv4": ["InterfaceName": "en0", "Router": "192.168.1.1"],
            "State:/Network/Service/B/IPv4": ["InterfaceName": "utun4", "Router": "10.66.0.1"],
            "State:/Network/Service/C/IPv4": ["InterfaceName": "en0"],
        ]
        XCTAssertEqual(addressing(store, of: "en0"), Addressing(
            ipv4: ["192.168.1.23"], ipv6: ["2001:db8::10"], routers: ["192.168.1.1"]))
        XCTAssertEqual(addressing(store, of: "en5"), Addressing())

        // Without flags every address counts.
        var plain = store
        plain["State:/Network/Interface/en0/IPv6"] = ["Addresses": ["2001:db8::10", "2001:db8::77"]]
        XCTAssertEqual(addressing(plain, of: "en0").ipv6, ["2001:db8::10", "2001:db8::77"])
    }

    func testAnAddressOrARouterThatIsGoneEndsTheConnections() {
        let home = Addressing(ipv4: ["192.168.1.23"], ipv6: ["2001:db8::10"], routers: ["192.168.1.1"])
        XCTAssertFalse(PathObserver.endsConnections(from: home, to: home))

        var address = home
        address.ipv4 = ["192.168.1.24"]
        XCTAssertTrue(PathObserver.endsConnections(from: home, to: address))
        var prefix = home
        prefix.ipv6 = ["2001:db8:1::10"]
        XCTAssertTrue(PathObserver.endsConnections(from: home, to: prefix))
        var router = home
        router.routers = ["192.168.1.254"]
        XCTAssertTrue(PathObserver.endsConnections(from: home, to: router))
        XCTAssertTrue(PathObserver.endsConnections(from: home, to: Addressing()))
    }

    func testOnlyTheFirstIpv4AddressMattersAmongTheNewOnes() {
        let ipv6 = Addressing(ipv6: ["2001:db8::10"])
        let ipv4 = Addressing(ipv4: ["192.168.1.23"], routers: ["192.168.1.1"])
        let both = Addressing(ipv4: ["192.168.1.23"], ipv6: ["2001:db8::10"], routers: ["192.168.1.1"])
        XCTAssertTrue(PathObserver.endsConnections(from: ipv6, to: both))
        XCTAssertFalse(PathObserver.endsConnections(from: ipv4, to: both))
        var second = both
        second.ipv4.insert("192.168.1.200")
        XCTAssertFalse(PathObserver.endsConnections(from: both, to: second))
        XCTAssertFalse(PathObserver.endsConnections(from: Addressing(), to: ipv6))
    }

    func testAPppLinkIsThePhysicalInterfaceOnlyWithoutAnother() {
        func chosen(_ interfaces: [(name: String, type: NWInterface.InterfaceType)]) -> String? {
            PathObserver.physicalIndex(among: interfaces).map { interfaces[$0].name }
        }
        // An L2TP VPN has the same name, over a network that stays listed.
        XCTAssertEqual(chosen([(name: "ppp0", type: .other), (name: "en0", type: .wifi)]), "en0")
        XCTAssertEqual(chosen([(name: "ppp0", type: .wiredEthernet), (name: "en7", type: .wiredEthernet)]), "en7")
        XCTAssertEqual(chosen([(name: "ppp0", type: .other), (name: "bridge0", type: .other)]), "bridge0")
        XCTAssertNil(chosen([(name: "utun4", type: .other), (name: "ipsec0", type: .other),
                             (name: "lo0", type: .loopback)]))
        XCTAssertNil(chosen([]))

        // PPPoE, or a modem, on the Mac itself.
        XCTAssertEqual(chosen([(name: "ppp0", type: .other)]), "ppp0")
        XCTAssertEqual(chosen([(name: "utun4", type: .other), (name: "ppp0", type: .other)]), "ppp0")
    }
}
