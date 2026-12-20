// SPDX-License-Identifier: MPL-2.0
//
// Cooperative cancellation of the connect-class request being served (port
// of the Windows connect_cancellation.h). The provider arms one token per
// cancellable request; `wireguard.cancelConnect` requests it from the
// concurrent status queue. Engines poll it in their bounded waits and then
// fail the attempt exactly as a timeout would: the fail-closed standby of
// the attempt is kept, so a cancellation never opens a leak. When the
// session stops, the token stays cancelled: the request in flight and every
// later one, including one that has not armed its token yet.

import Foundation

final class ConnectCancellation {
    private let condition = NSCondition()
    private var inFlight = false
    private var requested = false
    /// The session stops: every request is cancelled.
    private var closed = false

    /// One cancellable request starts.
    func begin() {
        condition.lock()
        requested = closed
        inFlight = true
        condition.unlock()
    }

    /// The cancellable request ended.
    func end() {
        condition.lock()
        inFlight = false
        requested = closed
        condition.unlock()
    }

    /// True when a cancellable request was in flight and is now cancelled.
    @discardableResult
    func request() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard inFlight else { return false }
        requested = true
        condition.broadcast()
        return true
    }

    /// The session stops: the request in flight and every later one are
    /// cancelled.
    func shutdown() {
        condition.lock()
        closed = true
        requested = true
        condition.broadcast()
        condition.unlock()
    }

    /// A new session starts.
    func reopen() {
        condition.lock()
        closed = false
        requested = false
        condition.unlock()
    }

    var isInFlight: Bool {
        condition.lock()
        defer { condition.unlock() }
        return inFlight
    }

    var isRequested: Bool {
        condition.lock()
        defer { condition.unlock() }
        return requested
    }

    /// Replaces a sleep in an engine wait. False, at once, when cancelled.
    func waitUnlessCancelled(milliseconds: UInt64) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        if requested { return false }
        if milliseconds == 0 { return true }
        let limit = Date(timeIntervalSinceNow: Double(milliseconds) / 1000.0)
        while !requested {
            if !condition.wait(until: limit) { break }
        }
        return !requested
    }
}
