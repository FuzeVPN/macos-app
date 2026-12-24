// SPDX-License-Identifier: MPL-2.0
//
// The packet drain of the standby (StandbyDrain), on a socket pair in place
// of the utun.

import Darwin
import Foundation
import XCTest

final class StandbyDrainTests: XCTestCase {
    private var pair: [Int32] = [-1, -1]

    override func setUpWithError() throws {
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair), 0)
    }

    override func tearDown() {
        for descriptor in pair where descriptor >= 0 { close(descriptor) }
    }

    private func send() {
        XCTAssertEqual(write(pair[1], [UInt8](repeating: 1, count: 4), 4), 4)
    }

    /// Whether a packet waits to be read, without reading it.
    private var waits: Bool {
        var byte: UInt8 = 0
        return recv(pair[0], &byte, 1, MSG_DONTWAIT | MSG_PEEK) > 0
    }

    private func drained() -> Bool {
        for _ in 0..<200 {
            if !waits { return true }
            usleep(10_000)
        }
        return false
    }

    func testPacketsAreDiscardedUntilTheDrainStops() {
        let drain = StandbyDrain()
        drain.start(fileDescriptor: pair[0])
        XCTAssertTrue(drain.isRunning)
        send()
        XCTAssertTrue(drained())

        drain.stop()
        XCTAssertFalse(drain.isRunning)
        send()
        XCTAssertTrue(waits)
        drain.start(fileDescriptor: pair[0])
        XCTAssertTrue(drained())
        drain.stop()
        XCTAssertFalse(drain.isRunning)
    }

    func testNothingIsReadOnceTheSessionStopped() {
        let drain = StandbyDrain()
        drain.start(fileDescriptor: pair[0])
        drain.close()
        XCTAssertFalse(drain.isRunning)
        // A connection that ends after the stop returns to the standby.
        drain.start(fileDescriptor: pair[0])
        XCTAssertFalse(drain.isRunning)
        send()
        XCTAssertTrue(waits)

        drain.reopen()
        XCTAssertFalse(drain.isRunning)
        drain.start(fileDescriptor: pair[0])
        XCTAssertTrue(drain.isRunning)
        XCTAssertTrue(drained())
        drain.stop()
        XCTAssertFalse(drain.isRunning)
    }
}
