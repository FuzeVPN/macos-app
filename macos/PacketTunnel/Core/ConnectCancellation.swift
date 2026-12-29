// SPDX-License-Identifier: MPL-2.0
//
// Cooperative cancellation of the connect-class request being served (port
// of the Windows connect_cancellation.h). The provider arms one token per
// cancellable request. The provider handles `cancelConnect` at admission,
// ahead of the serial queue. Engines poll it in their bounded waits and then
// fail the attempt exactly as a timeout would: the fail-closed standby of
// the attempt is kept, so a cancellation never opens a leak. When the
// session stops, the token stays cancelled: the request in flight and every
// later one, including one that has not armed its token yet.

import Foundation

final class ConnectCancellation {
    private struct Target: Equatable {
        let family: String
        let id: String
    }

    private let condition = NSCondition()
    private var inFlight = false
    private var requested = false
    private var committed = false
    private var current: Target?
    // A cancel can arrive before the operation, or after it ended. Keep
    // bounded space for these IDs (twice the serial queue capacity). A
    // replay never takes the ID of the old request stored on disk.
    private var pending: [Target] = []
    /// The session stops: every request is cancelled.
    private var closed = false

    /// One cancellable request starts.
    func begin() {
        begin(nil)
    }

    func begin(family: String, requestID: String) {
        begin(Target(family: family, id: requestID))
    }

    private func begin(_ target: Target?) {
        condition.lock()
        current = target
        committed = false
        requested = closed
        if let target = target, let index = pending.firstIndex(of: target) {
            pending.remove(at: index)
            requested = true
        }
        inFlight = true
        condition.unlock()
    }

    /// The cancellable request ended.
    func end() {
        condition.lock()
        inFlight = false
        committed = false
        current = nil
        requested = closed
        condition.unlock()
    }

    /// The last cancellable instant before committing the new activation.
    /// An accepted cancellation prevents this success. An already committed
    /// operation can no longer acknowledge cancellation of its request ID.
    func finishSuccessfulConnect() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard inFlight, !closed, !requested, !committed else { return false }
        committed = true
        return true
    }

    /// True when a cancellable request was in flight and is now cancelled.
    @discardableResult
    func request() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard inFlight, !committed else { return false }
        requested = true
        condition.broadcast()
        return true
    }

    /// Cancel only the named request, even if a different one of the
    /// same family is running. An older runner without IDs can cancel only
    /// the current application request of this family.
    func request(family: String, requestID: String?) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard !closed else { return false }
        if let requestID = requestID {
            guard UUID(uuidString: requestID) != nil else { return false }
            let target = Target(family: family, id: requestID)
            if target != current {
                if !pending.contains(target) {
                    if pending.count >= 128 { pending.removeFirst() }
                    pending.append(target)
                }
                return true
            }
        } else if current?.family != family {
            return false
        }
        guard !committed else { return false }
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
        committed = false
        current = nil
        inFlight = false
        pending.removeAll()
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
