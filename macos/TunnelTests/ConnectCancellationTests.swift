// SPDX-License-Identifier: MPL-2.0
//
// Cancellation of the connect request being served (ConnectCancellation).

import Foundation
import XCTest

final class ConnectCancellationTests: XCTestCase {
    func testOnlyARequestInFlightIsCancelled() {
        let cancellation = ConnectCancellation()
        XCTAssertFalse(cancellation.request())
        XCTAssertFalse(cancellation.isRequested)

        cancellation.begin()
        XCTAssertTrue(cancellation.isInFlight)
        XCTAssertTrue(cancellation.waitUnlessCancelled(milliseconds: 0))
        XCTAssertTrue(cancellation.waitUnlessCancelled(milliseconds: 1))
        XCTAssertTrue(cancellation.request())
        XCTAssertTrue(cancellation.isRequested)
        XCTAssertFalse(cancellation.waitUnlessCancelled(milliseconds: 0))
        cancellation.end()

        // The next request starts anew.
        XCTAssertFalse(cancellation.isInFlight)
        cancellation.begin()
        XCTAssertFalse(cancellation.isRequested)
    }

    func testAStopCancelsTheLaterRequestsToo() {
        let cancellation = ConnectCancellation()
        cancellation.begin()
        cancellation.shutdown()
        XCTAssertTrue(cancellation.isRequested)
        cancellation.end()
        XCTAssertTrue(cancellation.isRequested)
        cancellation.begin()
        XCTAssertTrue(cancellation.isRequested)
        XCTAssertFalse(cancellation.waitUnlessCancelled(milliseconds: 60_000))
        cancellation.end()

        cancellation.reopen()
        XCTAssertFalse(cancellation.isRequested)
    }

    func testACancellationEndsTheWaitAtOnce() {
        for stop in [false, true] {
            let cancellation = ConnectCancellation()
            cancellation.begin()
            let ended = expectation(description: "the wait ended")
            DispatchQueue.global().async {
                if !cancellation.waitUnlessCancelled(milliseconds: 60_000) { ended.fulfill() }
            }
            if stop { cancellation.shutdown() } else { cancellation.request() }
            wait(for: [ended], timeout: 10)
        }
    }
}
