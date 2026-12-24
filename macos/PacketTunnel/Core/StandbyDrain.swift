// SPDX-License-Identifier: MPL-2.0
//
// Packet drain of the standby phase. While no engine owns the session, the
// standby routes send traffic into the utun; reading and discarding it here
// keeps the interface queue empty (the traffic is blocked, not queued). The
// drain reads the descriptor directly with MSG_DONTWAIT, so it never changes
// the descriptor flags shared with the engine's duplicate, never calls
// packetFlow.readPackets and never closes the descriptor (owned by the
// system). It is stopped synchronously before an engine takes the utun.

import Darwin
import Foundation

final class StandbyDrain {
    private static let bufferSize = 65536
    /// Bound of one read burst, so that the queue stays responsive.
    private static let burst = 512

    private let queue = DispatchQueue(label: "com.fuzevpn.mac.tunnel.drain", qos: .utility)
    private let buffer: UnsafeMutableRawPointer
    private var source: DispatchSourceRead?
    private var descriptor: Int32 = -1
    /// The session stopped: nothing starts again before `reopen`.
    private var closed = false

    init() {
        buffer = UnsafeMutableRawPointer.allocate(byteCount: StandbyDrain.bufferSize, alignment: 16)
    }

    deinit {
        // The event handler holds only a weak reference: nothing runs now.
        source?.cancel()
        buffer.deallocate()
    }

    /// Starts draining `fd` (idempotent for the same descriptor, nothing
    /// once closed).
    func start(fileDescriptor fd: Int32) {
        queue.sync {
            if closed || (source != nil && descriptor == fd) { return }
            cancelSource()
            let reader = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            reader.setEventHandler { [weak self] in
                self?.drain(fd)
            }
            descriptor = fd
            source = reader
            reader.resume()
        }
    }

    /// Stops draining. Returns once no read can happen any more.
    func stop() {
        queue.sync { cancelSource() }
    }

    /// Stops draining for good: a connection of the stopped session that
    /// ends later must not read the utun of the next one.
    func close() {
        queue.sync {
            closed = true
            cancelSource()
        }
    }

    /// A new session starts.
    func reopen() {
        queue.sync { closed = false }
    }

    var isRunning: Bool {
        queue.sync { source != nil }
    }

    // MARK: Queue-confined

    private func cancelSource() {
        // No cancel handler: the descriptor belongs to the system.
        source?.cancel()
        source = nil
        descriptor = -1
    }

    private func drain(_ fd: Int32) {
        guard source != nil, descriptor == fd else { return }
        for _ in 0..<StandbyDrain.burst {
            let count = recv(fd, buffer, StandbyDrain.bufferSize, MSG_DONTWAIT)
            if count > 0 { continue }
            if count < 0 && errno == EINTR { continue }
            if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { return }
            // Closed or failed descriptor: stop polling it.
            cancelSource()
            return
        }
    }
}
