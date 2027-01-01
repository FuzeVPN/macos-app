// SPDX-License-Identifier: MPL-2.0
//
// The restore record and the session ledger on disk (RestoreRecord,
// SessionLedger): when they are written, kept, refused and deleted.

import Darwin
import Foundation
import XCTest

final class RestoreRecordTests: XCTestCase {
    private var directory = FileManager.default.temporaryDirectory

    private var recordPath: String { directory.appendingPathComponent("restore.json").path }
    private var ledgerPath: String { directory.appendingPathComponent("session-end.json").path }

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("TunnelTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    private func request(_ account: String = "account-1") -> TunnelRequest {
        TunnelRequest(
            method: "wireguard.connect",
            args: .object(["accountId": .string(account)]),
            secret: .object(["privateKey": .string("synthetic")]))
    }

    private func write(_ data: Data, to path: String) throws {
        try data.write(to: URL(fileURLWithPath: path))
    }

    // MARK: Record

    func testARecordIsReadBackWithItsSecret() throws {
        let record = RestoreRecord(directory: directory)
        XCTAssertFalse(record.exists)
        XCTAssertNil(record.load())
        XCTAssertTrue(record.save(request()))
        XCTAssertTrue(record.save(request("account-2")))
        XCTAssertTrue(record.exists)

        let restored = try XCTUnwrap(RestoreRecord(directory: directory).load())
        XCTAssertEqual(restored.method, "wireguard.connect")
        XCTAssertEqual(restored.args?["accountId"]?.stringValue, "account-2")
        XCTAssertEqual(restored.secret?["privateKey"]?.stringValue, "synthetic")

        let attributes = try FileManager.default.attributesOfItem(atPath: recordPath)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["restore.json"])
    }

    func testAStopKeepsTheRecordAndRefusesALateOne() {
        let record = RestoreRecord(directory: directory)
        XCTAssertTrue(record.save(request()))
        record.seal()
        // A connect that ends after the stop.
        XCTAssertFalse(record.save(request("account-2")))
        XCTAssertEqual(record.load()?.args?["accountId"]?.stringValue, "account-1")
        // A Disconnect during the stop.
        record.delete()
        XCTAssertFalse(record.exists)
        XCTAssertFalse(record.save(request()))
        XCTAssertFalse(record.exists)

        record.reopen()
        XCTAssertTrue(record.save(request()))
    }

    func testDeletingTwiceIsHarmless() {
        let record = RestoreRecord(directory: directory)
        XCTAssertTrue(record.save(request()))
        record.delete()
        record.delete()
        XCTAssertNil(record.load())
        XCTAssertFalse(record.exists)
    }

    func testAnUnreadableRecordIsDeleted() throws {
        let record = RestoreRecord(directory: directory)
        let contents = [
            Data(#"{"v":1,"id":"a""#.utf8),
            Data(#"{"v":2,"id":"a","method":"wireguard.connect"}"#.utf8),
            Data(repeating: 0x20, count: TunnelIPC.maximumMessageBytes + 1),
            Data(),
        ]
        for (index, content) in contents.enumerated() {
            try write(content, to: recordPath)
            XCTAssertNil(record.load(), "content \(index)")
            XCTAssertFalse(record.exists, "content \(index)")
        }
    }

    func testALinkIsNeverFollowed() throws {
        let target = directory.appendingPathComponent("target").path
        let content = try request().encoded()
        try write(content, to: target)
        try FileManager.default.createSymbolicLink(atPath: recordPath, withDestinationPath: target)

        let record = RestoreRecord(directory: directory)
        XCTAssertNil(record.load())
        record.delete()
        XCTAssertFalse(record.exists)
        XCTAssertEqual(FileManager.default.contents(atPath: target), content)

        try FileManager.default.createSymbolicLink(atPath: recordPath, withDestinationPath: target)
        XCTAssertTrue(record.save(request("account-2")))
        XCTAssertEqual(record.load()?.args?["accountId"]?.stringValue, "account-2")
        XCTAssertEqual(FileManager.default.contents(atPath: target), content)
    }

    func testWithoutAContainerNothingIsWritten() {
        let record = RestoreRecord(directory: nil)
        XCTAssertFalse(record.save(request()))
        XCTAssertFalse(record.exists)
        XCTAssertNil(record.load())
        record.delete()
    }

    func testInterruptedAndShortReadsAreCompleted() throws {
        var calls = 0
        let bytes = try ExtensionStorage.readFully(count: 4) { pointer, count in
            calls += 1
            if calls == 1 { errno = EINTR; return -1 }
            pointer.storeBytes(of: UInt8(count), as: UInt8.self)
            return 1
        }
        XCTAssertEqual(bytes, [4, 3, 2, 1])
        XCTAssertThrowsError(try ExtensionStorage.readFully(count: 4) { _, _ in 0 })
    }

    func testTemporaryFailureNeverAdmitsAnEarlierEpoch() throws {
        for expected in ["old", "new"] {
            var unreadable = true
            let record = RestoreRecord(directory: directory, read: { path, limit in
                if unreadable { throw ExtensionStorage.ReadError.unavailable }
                return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
            })
            var saved = request()
            saved.epoch = "old"
            XCTAssertTrue(record.save(saved))
            guard case .unavailable = record.current(epoch: expected) else {
                XCTFail("An unavailable record must be retried")
                return
            }
            XCTAssertTrue(record.exists)
            unreadable = false
            let retry = record.current(epoch: expected)
            if expected == "old" {
                XCTAssertEqual(retry.request?.id, saved.id)
            } else {
                guard case .invalid = retry else { XCTFail("Old activation accepted"); return }
                XCTAssertNil(record.current(epoch: expected).request)
                XCTAssertFalse(record.exists)
            }
        }
    }

    func testDelayedReconnectCannotInterruptAnotherDesktopOrEraseItsRecord() throws {
        let a = SessionMutation(user: "501", generation: "first")
        let b = SessionMutation(user: "502", generation: "second")
        let savedA = [TunnelIPC.configurationUserKey: a.user, TunnelIPC.configurationEpochKey: "epoch-A"]
        let savedB = [TunnelIPC.configurationUserKey: b.user, TunnelIPC.configurationEpochKey: "epoch-B"]
        func identity(_ user: String) -> JSONValue {
            .object(["binding": .object(["user": .string(user), "account": .string("same-account")])])
        }
        let record = RestoreRecord(directory: directory)
        var activation = TunnelRequest(method: "wireguard.connect", secret: identity(b.user), epoch: "epoch-B")
        activation.mutation = b
        XCTAssertTrue(record.save(activation))
        let original = try Data(contentsOf: URL(fileURLWithPath: recordPath))
        XCTAssertNil(record.load()?.mutation)
        for method in ["wireguard.reconnect", "openvpn.reconnect", "wireguard.connect", "openvpn.importAndConnect"] {
            var message = TunnelRequest(method: method, secret: identity(a.user), epoch: "epoch-A")
            message.mutation = a
            let queued = try TunnelRequest.decode(try message.encoded())
            // The same message is valid on A. Either the admission check or
            // the next check at the head of the queue can now encounter B.
            XCTAssertNil(SessionMutation.refusal(queued, live: a, saved: savedA))
            let replay = ConnectCancellation()
            replay.begin()
            if SessionMutation.refusal(queued, live: b, saved: savedB) == nil {
                replay.request()
                _ = record.retainOnlyAccount(of: queued)
            }
            XCTAssertFalse(replay.isRequested, method)
            XCTAssertEqual(record.current(epoch: "epoch-B", user: b.user).request?.id, activation.id)
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: recordPath)), original)
        }
        // A nested AmneziaWG identity must match as well, even with a
        // current generation and a matching primary WireGuard identity.
        var mixed = TunnelRequest(method: "wireguard.reconnect", secret: .object([
            "binding": try XCTUnwrap(identity(b.user)["binding"]),
            "amneziaWgProfile": identity(a.user),
        ]), epoch: "epoch-B")
        mixed.mutation = b
        XCTAssertEqual(SessionMutation.refusal(mixed, live: b, saved: savedB)?.code, "runtime_owned_by_another_user")
        mixed.secret = nil
        XCTAssertNil(SessionMutation.refusal(mixed, live: b, saved: savedB))
    }

    func testDisconnectReachesASessionThatKeptTheFormerUser() {
        // On-demand started this session for A, between the stop made by B
        // and the save that names B.
        let live = SessionMutation(user: "501", generation: "first")
        let saved = [TunnelIPC.configurationUserKey: "502", TunnelIPC.configurationEpochKey: "epoch-B"]
        func refusal(_ method: String, user: String = "502", generation: String = "first") -> String? {
            var message = TunnelRequest(method: method, epoch: "epoch-B")
            message.mutation = SessionMutation(user: user, generation: generation)
            return SessionMutation.probeRefusal(expectedUser: user, live: live)?.code ??
                SessionMutation.refusal(message, live: live, saved: saved)?.code
        }
        for method in SessionMutation.releases {
            // Both desktops name the saved user before a Disconnect.
            XCTAssertNil(refusal(method), "Nobody can disconnect this session")
            XCTAssertEqual(refusal(method, generation: "second"), "connection_cancelled")
            XCTAssertEqual(refusal(method, user: "501"), "runtime_owned_by_another_user")
            XCTAssertEqual(refusal(method, user: "503"), "runtime_owned_by_another_user")
        }
        // It stays A's: B's connection replaces it, never continues on it.
        for method in SessionMutation.prepareMethods.union(SessionMutation.connectMethods) {
            XCTAssertEqual(refusal(method), "runtime_owned_by_another_user", method)
        }
    }

    func testAnInterruptedAccountChangeCannotResumeThePreviousUserOrAccount() {
        func connect(_ user: String, _ account: String, nested: Bool = false) -> TunnelRequest {
            let binding: JSONValue = .object(["user": .string(user), "account": .string(account)])
            let secret: JSONValue = .object(["binding": binding])
            return TunnelRequest(
                method: nested ? "wireguard.reconnect" : "openvpn.importAndConnect",
                secret: nested ? .object(["amneziaWgProfile": secret]) : secret, epoch: "live")
        }
        let previous = connect("501", "A")
        for failures in [0, 1, 2] {
            for attempt in [connect("501", "B"), connect("502", "A"), connect("502", "A", nested: true)] {
                var remaining = failures
                let record = RestoreRecord(directory: directory, read: { path, limit in
                    if remaining > 0 {
                        remaining -= 1
                        throw ExtensionStorage.ReadError.unavailable
                    }
                    return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
                })
                XCTAssertTrue(record.save(previous))
                XCTAssertTrue(record.retainOnlyAccount(of: attempt))
                // The new engine failed: no save follows. Check on-disk state
                // again from a fresh instance, after all reads recover.
                XCTAssertFalse(record.exists)
                XCTAssertNil(RestoreRecord(directory: directory).current(epoch: "live").request)
            }
        }
        var failOnce = true
        let record = RestoreRecord(directory: directory, read: { path, limit in
            if failOnce { failOnce = false; throw ExtensionStorage.ReadError.unavailable }
            return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
        })
        XCTAssertTrue(record.save(previous))
        XCTAssertTrue(record.retainOnlyAccount(of: connect("501", "A")))
        XCTAssertEqual(record.current(epoch: "live", user: "501").request?.id, previous.id)
        XCTAssertNil(record.current(epoch: "live", user: "502").request)
        XCTAssertFalse(record.exists)
    }

    func testIdentityRemovalCannotAcknowledgeAnUnreadableRecord() {
        var unavailable = true
        let record = RestoreRecord(directory: directory, read: { path, limit in
            if unavailable { throw ExtensionStorage.ReadError.unavailable }
            return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
        })
        let deleteOpenVpn: (TunnelRequest) -> Bool = {
            RestorePolicy.clearsRecord("openvpn.deleteProfile", of: $0.method)
        }
        let saved = TunnelRequest(method: "openvpn.importAndConnect", epoch: "active")
        XCTAssertTrue(record.save(saved))
        // A failure leaves the matching Keychain identity intact in Runner.
        XCTAssertFalse(record.deleteIfMatching(deleteOpenVpn))
        XCTAssertTrue(record.exists)
        unavailable = false
        XCTAssertTrue(record.deleteIfMatching(deleteOpenVpn))
        XCTAssertNil(record.current(epoch: "active").request)
        XCTAssertFalse(record.exists)
        XCTAssertTrue(record.deleteIfMatching(deleteOpenVpn))
        let unrelated = request()
        XCTAssertTrue(record.save(unrelated))
        XCTAssertTrue(record.deleteIfMatching(deleteOpenVpn))
        XCTAssertEqual(record.load()?.id, unrelated.id)
    }

    func testIdentityRemovalRequiresBothUnlinksToSucceed() throws {
        let record = RestoreRecord(directory: directory)
        for path in [recordPath, recordPath + ".tmp"] {
            // A directory cannot be unlinked, even by privileged test hosts.
            if path != recordPath { XCTAssertTrue(record.save(request())) }
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
            XCTAssertFalse(record.deleteIfMatching { _ in true })
            XCTAssertFalse(record.delete())
            try FileManager.default.removeItem(atPath: path)
            XCTAssertTrue(record.deleteIfMatching { _ in true })
            XCTAssertFalse(record.exists)
        }
        XCTAssertFalse(RestoreRecord(directory: nil).deleteIfMatching { _ in true })
    }

    func testInterruptedWriteIsPurgedOnStartAndOnRelease() throws {
        let path = recordPath + ".tmp"
        let data = try request().encoded()
        for hasRecord in [false, true] {
            let record = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
            if hasRecord { try write(data, to: recordPath) }
            try write(data, to: path)
            record.reopen()
            XCTAssertFalse(FileManager.default.fileExists(atPath: path))
            XCTAssertEqual(record.exists, hasRecord)
            try write(data, to: path)
            record.delete()
            XCTAssertFalse(record.exists)
            XCTAssertFalse(FileManager.default.fileExists(atPath: path))
        }
    }

    func testAStoppedProviderCannotReleaseTheNextProvidersFiles() throws {
        let a = RestoreSession(directory: directory)
        let first = RestoreRecord(directory: directory, session: a)
        let firstLedger = SessionLedger(directory: directory, session: a)
        first.reopen()
        firstLedger.markRunning()
        XCTAssertTrue(first.save(request()))
        first.seal()
        firstLedger.seal(.user, released: false)
        let b = RestoreSession(directory: directory)
        let second = RestoreRecord(directory: directory, session: b)
        let nextLedger = SessionLedger(directory: directory, session: b)
        second.reopen()
        nextLedger.markRunning()
        let active = request("account-2")
        XCTAssertTrue(second.save(active))
        // A Disconnect already queued in the first provider finishes late.
        XCTAssertFalse(first.delete())
        XCTAssertFalse(first.deleteIfMatching { _ in true })
        firstLedger.markReleased()
        firstLedger.seal(.configuration, released: true)
        firstLedger.confirmRelease(marked: true, deleting: first)
        XCTAssertTrue(a.isSuperseded)
        XCTAssertEqual(nextLedger.load()?.state, .running)
        XCTAssertEqual(second.load()?.id, active.id)
        DispatchQueue.concurrentPerform(iterations: 8) { index in
            if index.isMultiple(of: 2) { first.delete() } else { XCTAssertTrue(second.save(active)) }
        }
        XCTAssertEqual(second.load()?.id, active.id)
    }

    private func connection(of account: String) -> TunnelRequest {
        let binding: JSONValue = .object(["user": .string("501"), "account": .string(account)])
        return TunnelRequest(method: "wireguard.connect", secret: .object(["binding": binding]))
    }

    func testAConnectionClaimsTheFilesThatTheStartOfItsSessionCouldNot() throws {
        let connect = connection(of: "A")
        // What a failed write leaves: no file, an empty one, a part of the ID.
        for (index, left) in ([nil, "", "0F5C"] as [String?]).enumerated() {
            let files = directory.appendingPathComponent("\(index)", isDirectory: true)
            let owner = files.appendingPathComponent("session-owner")
            // Two providers follow each other while a directory of that name
            // refuses the write of both.
            try FileManager.default.createDirectory(at: owner, withIntermediateDirectories: true)
            let a = RestoreSession(directory: files)
            let first = RestoreRecord(directory: files, session: a)
            first.reopen()
            first.seal()
            let b = RestoreSession(directory: files)
            let second = RestoreRecord(directory: files, session: b)
            let ledger = SessionLedger(directory: files, session: b)
            second.reopen()
            XCTAssertFalse(second.retainOnlyAccount(of: connect))
            try FileManager.default.removeItem(at: owner)
            if let left = left { try write(Data(left.utf8), to: owner.path) }

            // The stopped provider never claims them, nor does what runs
            // without the application.
            XCTAssertFalse(first.retainOnlyAccount(of: connect))
            XCTAssertFalse(first.delete())
            ledger.markRunning()
            XCTAssertNil(ledger.load())
            XCTAssertEqual(try? String(contentsOf: owner, encoding: .utf8), left)

            XCTAssertTrue(second.retainOnlyAccount(of: connect))
            XCTAssertFalse(b.isSuperseded)
            ledger.markRunning()
            XCTAssertEqual(ledger.load()?.state, .running)
            XCTAssertTrue(second.save(connect))
            XCTAssertFalse(first.retainOnlyAccount(of: connection(of: "B")))
            XCTAssertTrue(a.isSuperseded)
            XCTAssertEqual(second.load()?.id, connect.id)
        }
    }

    func testAConnectionNeverClaimsTheFilesOfAnotherSession() throws {
        let owner = directory.appendingPathComponent("session-owner")
        try FileManager.default.createDirectory(at: owner, withIntermediateDirectories: false)
        let session = RestoreSession(directory: directory)
        let record = RestoreRecord(directory: directory, session: session)
        record.reopen()
        try FileManager.default.removeItem(at: owner)
        let other = UUID().uuidString
        try write(Data(other.utf8), to: owner.path)
        XCTAssertFalse(record.retainOnlyAccount(of: connection(of: "A")))
        XCTAssertEqual(try String(contentsOf: owner, encoding: .utf8), other)
        XCTAssertTrue(session.isSuperseded)
    }

    func testAmneziaCommitAfterARecoveredReplyKeepsOnlyTheCurrentCandidate() throws {
        let record = RestoreRecord(directory: directory)
        let token = UUID().uuidString
        var request = TunnelRequest(method: "wireguard.connectAmneziaWg", secret: .object([
            "privateKey": .string("synthetic"), TunnelIPC.restoreTransaction: .string(token),
        ]), epoch: "next")
        request.wireGuardDeadlineMs = TunnelIPC.wireGuardReplyMs
        XCTAssertTrue(record.stage(request, nowMs: { 5_000 }))
        // The original answer was lost. Read the receipt at 115 s, then
        // commit the profile after a local Keychain write.
        XCTAssertTrue(record.commit(token: token, epoch: "next", nowMs: { 120_000 }))
        let saved = try XCTUnwrap(record.current(epoch: "next").request)
        XCTAssertEqual(saved.id, request.id)
        XCTAssertNil(saved.wireGuardDeadlineMs)
        XCTAssertNil(saved.secret?[TunnelIPC.restoreTransaction])
        XCTAssertFalse(record.commit(token: token, epoch: "next", nowMs: { 121_000 }))

        request.id = UUID().uuidString
        XCTAssertTrue(record.stage(request, nowMs: { 5_000 }))
        XCTAssertFalse(record.commit(token: token, epoch: "next", nowMs: { 145_000 }))
        request.wireGuardDeadlineMs = .max
        XCTAssertTrue(record.stage(request, nowMs: { 5_000 }))
        XCTAssertFalse(record.commit(token: token, epoch: "next", nowMs: { 150_000 }))
        request.method = "openvpn.importAndConnect"
        XCTAssertTrue(record.stage(request, nowMs: { 5_000 }))
        XCTAssertFalse(record.commit(token: token, epoch: "next", nowMs: { 65_000 }))
        XCTAssertEqual(record.current(epoch: "next").request?.id, saved.id)
    }

    func testOnlyTheMatchingKeychainCommitReplacesThePreviousActivation() throws {
        for method in ["openvpn.importAndConnect", "wireguard.connectAmneziaWg"] {
            let record = RestoreRecord(directory: directory)
            let previous = request()
            XCTAssertTrue(record.save(previous))
            let token = UUID().uuidString
            let next = TunnelRequest(method: method, secret: .object([
                "privateKey": .string("synthetic"), TunnelIPC.restoreTransaction: .string(token),
            ]), epoch: "next")
            XCTAssertTrue(record.stage(next))
            XCTAssertEqual(RestoreRecord(directory: directory).load()?.id, previous.id)
            XCTAssertFalse(record.commit(token: token, epoch: "old"))
            XCTAssertFalse(record.commit(token: UUID().uuidString, epoch: "next"))
            // Keychain failed. Suspension or stop discards the candidate.
            record.discardPending()
            XCTAssertFalse(record.commit(token: token, epoch: "next"))
            XCTAssertEqual(record.load()?.id, previous.id)
            XCTAssertTrue(record.stage(next))
            record.seal()
            record.reopen()
            XCTAssertFalse(record.commit(token: token, epoch: "next"))
            XCTAssertEqual(record.load()?.id, previous.id)
            XCTAssertTrue(record.stage(next))
            XCTAssertTrue(record.commit(token: token, epoch: "next"))
            XCTAssertFalse(record.commit(token: token, epoch: "next"))
            let committed = try XCTUnwrap(record.current(epoch: "next").request)
            XCTAssertEqual(committed.id, next.id)
            XCTAssertNil(committed.secret?[TunnelIPC.restoreTransaction])
        }
    }

    // MARK: Ledger

    private func onDemandStart(_ ledger: SessionLedger, boot: String? = BootSession.current()) -> OnDemandStart {
        RestorePolicy.onDemandStart(
            previous: ledger.load(), boot: boot, released: false, killSwitch: true, hasRecord: true)
    }

    func testAUserStopRefusesTheNextStartOfThisBootSessionOnly() {
        XCTAssertNotNil(BootSession.current())
        let ledger = SessionLedger(directory: directory)
        XCTAssertNil(ledger.load())
        ledger.markRunning()
        XCTAssertEqual(ledger.load()?.state, .running)
        XCTAssertEqual(onDemandStart(ledger), .replay)

        ledger.seal(.user, released: false)
        XCTAssertEqual(ledger.load()?.state, .stopped)
        XCTAssertEqual(ledger.load()?.stop, .user)
        XCTAssertEqual(ledger.load()?.boot, BootSession.current())
        XCTAssertNotNil(ledger.load()?.atMs)
        XCTAssertEqual(onDemandStart(ledger), .refuse(RestorePolicy.stoppedOutsideApp))
        XCTAssertEqual(onDemandStart(ledger, boot: "another boot session"), .replay)
    }

    func testAUserStopReleasesForGoodOnlyOnceNoRestartExplainsIt() throws {
        let ledger = SessionLedger(directory: directory)
        let record = RestoreRecord(directory: directory)
        XCTAssertTrue(record.save(request()))
        ledger.markRunning()
        ledger.seal(.user, released: false)
        let stoppedAt = try XCTUnwrap(ledger.load()?.atMs)
        // On demand tries again while the Mac may be restarting.
        ledger.confirmRelease(marked: false, deleting: record, nowMs: stoppedAt)
        XCTAssertEqual(ledger.load()?.state, .stopped)
        XCTAssertTrue(record.exists)
        XCTAssertEqual(onDemandStart(ledger, boot: "another boot session"), .replay)

        ledger.confirmRelease(
            marked: false, deleting: record, nowMs: stoppedAt + RestorePolicy.restartDurationMs)
        XCTAssertEqual(ledger.load()?.state, .released)
        XCTAssertFalse(record.exists)
    }

    func testALateConfirmationLeavesTheNextSessionAlone() throws {
        let stopped = SessionLedger(directory: directory)
        stopped.markRunning()
        stopped.seal(.user, released: false)
        let stoppedAt = try XCTUnwrap(stopped.load()?.atMs)

        let next = SessionLedger(directory: directory)
        let record = RestoreRecord(directory: directory)
        next.markRunning()
        XCTAssertTrue(record.save(request()))
        stopped.confirmRelease(
            marked: false, deleting: record, nowMs: stoppedAt + RestorePolicy.restartDurationMs)
        XCTAssertEqual(next.load()?.state, .running)
        XCTAssertTrue(record.exists)
    }

    func testTheReleaseMarkerIsConfirmedAtOnce() {
        let ledger = SessionLedger(directory: directory)
        let record = RestoreRecord(directory: directory)
        XCTAssertTrue(record.save(request()))
        ledger.markRunning()
        ledger.confirmRelease(marked: true, deleting: record)
        XCTAssertEqual(ledger.load()?.state, .released)
        XCTAssertFalse(record.exists)
    }

    func testARunningSessionThatCannotBeRecordedLeavesNoEarlierRelease() throws {
        SessionLedger(directory: directory).markReleased()
        // The temporary file cannot be created, as on a full disk.
        try FileManager.default.createDirectory(atPath: ledgerPath + ".tmp", withIntermediateDirectories: false)

        let ledger = SessionLedger(directory: directory)
        ledger.markRunning()
        XCTAssertNil(ledger.load())
        XCTAssertEqual(onDemandStart(ledger), .replay)

        // The Mac restarts, with room on the disk again.
        try FileManager.default.removeItem(atPath: ledgerPath + ".tmp")
        ledger.seal(.user, released: false)
        XCTAssertEqual(ledger.load()?.state, .stopped)
        XCTAssertEqual(onDemandStart(ledger, boot: "another boot session"), .replay)
    }

    func testAStartThatEndsAfterTheStopDoesNotRunTheSessionAgain() {
        let ledger = SessionLedger(directory: directory)
        ledger.markRunning()
        ledger.seal(.user, released: false)
        ledger.markRunning()
        XCTAssertEqual(ledger.load()?.state, .stopped)

        ledger.reopen()
        ledger.markRunning()
        XCTAssertEqual(ledger.load()?.state, .running)
    }

    func testAStopNeverUndoesARelease() {
        let ledger = SessionLedger(directory: directory)
        ledger.markRunning()
        ledger.markReleased()
        XCTAssertEqual(ledger.load()?.state, .released)
        ledger.seal(.session, released: false)
        XCTAssertEqual(ledger.load()?.state, .released)
        XCTAssertEqual(onDemandStart(ledger, boot: "another boot session"), .refuse(RestorePolicy.stoppedOutsideApp))
    }

    func testARemovedConfigurationReleases() {
        let ledger = SessionLedger(directory: directory)
        ledger.markRunning()
        ledger.seal(.configuration, released: RestorePolicy.releasesAtStop(.configuration))
        XCTAssertEqual(ledger.load()?.state, .released)
    }

    func testAnUnreadableLedgerRestores() throws {
        try write(Data(#"{"state":"paused"}"#.utf8), to: ledgerPath)
        let ledger = SessionLedger(directory: directory)
        XCTAssertNil(ledger.load())
        XCTAssertFalse(FileManager.default.fileExists(atPath: ledgerPath))
        XCTAssertEqual(onDemandStart(ledger), .replay)
    }

    func testOpenVpnPushRejectionSurvivesANumericOnlyDisconnectError() {
        let code = "openvpn_profile_crypto_failed"
        let error = TunnelError(code).nsError
        let numericOnly = NSError(domain: error.domain, code: error.code, userInfo: nil)
        XCTAssertEqual(TunnelError(nsError: numericOnly)?.code, code)
    }

    private let openVpnBinding = JSONValue.object([
        "user": .string("user"), "account": .string("account"),
        "csr": .string("csr"), "device": .string("device"),
    ])

    private func openVpnActivation(_ certificate: String, token: String? = nil) -> TunnelRequest {
        var secret: [String: JSONValue] = ["privateKeyPem": .string("synthetic"), "binding": openVpnBinding]
        if let token = token { secret[TunnelIPC.restoreTransaction] = .string(token) }
        return TunnelRequest(
            method: TunnelMethod.openvpn("importAndConnect"),
            args: .object([
                "certificatePem": .string(certificate), "caCertificatePem": .string("ca"),
                "tlsCryptV2ClientKey": .string("tls"), "endpoint": .string("192.0.2.1"),
                "address": .string("10.8.0.2/32"), "serverName": .string("test"),
                "ciphers": .array([.string("AES-256-GCM")]), "dns": .array([.string("10.8.0.1")]),
            ]), secret: .object(secret))
    }

    func testOpenVpnReconnectCannotReplayARefusalQueuedBehindIt() throws {
        final class Reconnect {
            var state: OpenVpnController.ReconnectState
            var imported: [String] = []
            var code: String?
            init(_ record: RestoreRecord) { state = .init(record: record) }
        }
        for sameProfile in [true, false] {
            let record = RestoreRecord(directory: directory)
            let running = openVpnActivation("running")
            let stored = sameProfile ? running : openVpnActivation("previous")
            let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
            let map = try XCTUnwrap(ArgumentMap(running.args))
            let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
            let request = Reconnect(record)
            request.state.accept(activation, binding: binding)
            XCTAssertTrue(record.save(stored))

            let queue = DispatchQueue(label: "test.openvpn.reconnect")
            let beforeLookup = DispatchSemaphore(value: 0)
            let resume = DispatchSemaphore(value: 0)
            queue.async {
                beforeLookup.signal()
                guard resume.wait(timeout: .now() + 5) == .success else { XCTFail("No refusal"); return }
                XCTAssertNil(request.state.cache)
                request.code = request.state.cacheMiss(for: binding)?.code
                if let fallback = record.current(epoch: nil, user: binding.user).request,
                   let kept = OpenVpnIdentityBinding(fallback.secret?["binding"]), kept.matches(binding) {
                    request.imported.append(RestorePolicy.replay(of: fallback, protection: [:]).id)
                }
            }
            XCTAssertEqual(beforeLookup.wait(timeout: .now() + 5), .success)
            request.state.reject(activation, code: "openvpn_profile_crypto_failed")
            queue.async { record.discardRejectedOpenVpn() }
            // The worker has not read or deleted anything on disk.
            XCTAssertEqual(record.load()?.id, stored.id)
            resume.signal()
            queue.sync {}
            XCTAssertEqual(request.code, "openvpn_profile_crypto_failed")
            XCTAssertEqual(request.imported, sameProfile ? [] : [stored.id])
            XCTAssertEqual(record.load()?.id, sameProfile ? nil : stored.id)
        }
    }

    func testAnOpenVpnRefusalOutranksItsDelayedSaveButNotANewSuccess() throws {
        let record = RestoreRecord(directory: directory)
        let previous = openVpnActivation("previous")
        XCTAssertTrue(record.save(previous))
        let running = openVpnActivation("running")
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let map = try XCTUnwrap(ArgumentMap(running.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var state = OpenVpnController.ReconnectState(record: record)
        state.accept(activation, binding: binding)
        let cached = try XCTUnwrap(state.cache)
        state.reject(activation, code: "openvpn_profile_rejected")
        XCTAssertEqual(state.rejection(for: cached.binding)?.code, "openvpn_profile_rejected")
        // updateRestoreRecord for the rejected success is still in flight.
        XCTAssertTrue(record.save(running))
        XCTAssertEqual(record.current(epoch: nil).request?.id, previous.id)
        let token = UUID().uuidString
        let staged = openVpnActivation("running", token: token)
        XCTAssertTrue(record.stage(staged))
        XCTAssertFalse(record.commit(token: token, epoch: nil))
        XCTAssertEqual(record.current(epoch: nil).request?.id, previous.id)

        // The deferred cleanup from the earlier Core generation runs last.
        state.accept(activation, binding: binding)
        XCTAssertNil(state.rejection(for: binding))
        XCTAssertTrue(record.save(running))
        record.discardRejectedOpenVpn()
        XCTAssertEqual(record.current(epoch: nil).request?.id, running.id)
    }

    func testRejectedOpenVpnCandidateCannotCommitBeforeQueuedCleanup() throws {
        let record = RestoreRecord(directory: directory)
        let previous = openVpnActivation("previous")
        XCTAssertTrue(record.save(previous))
        let token = UUID().uuidString
        let candidate = openVpnActivation("candidate", token: token)
        let map = try XCTUnwrap(ArgumentMap(candidate.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var state = OpenVpnController.ReconnectState(record: record)
        state.accept(activation, binding: nil)
        XCTAssertTrue(record.stage(candidate))
        state.reject(activation, code: "openvpn_profile_rejected")
        XCTAssertFalse(record.commit(token: token, epoch: nil))
        record.discardRejectedOpenVpn()
        XCTAssertEqual(record.current(epoch: nil).request?.id, previous.id)
    }

    func testAnOpenVpnRejectionDuringReplacementBelongsOnlyToTheRetiringGeneration() throws {
        let record = RestoreRecord(directory: directory)
        let running = openVpnActivation("running")
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let map = try XCTUnwrap(ArgumentMap(running.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var state = OpenVpnController.ReconnectState(record: record)
        state.accept(activation, binding: binding)
        XCTAssertTrue(record.save(running))
        let snapshot = try XCTUnwrap(state.cache)
        state.retire(generation: 9, arguments: activation)
        XCTAssertFalse(state.rejectDuringReplacement(generation: 8, code: "openvpn_profile_rejected"))
        XCTAssertFalse(state.rejectDuringReplacement(generation: 9, code: "openvpn_transport_failed"))
        XCTAssertNil(state.rejection(for: snapshot.binding))
        XCTAssertEqual(record.current(epoch: nil).request?.id, running.id)
        XCTAssertTrue(state.rejectDuringReplacement(generation: 9, code: "openvpn_profile_rejected"))
        state.joined(generation: 9)
        XCTAssertEqual(state.rejection(for: snapshot.binding)?.code, "openvpn_profile_rejected")
        XCTAssertNil(record.current(epoch: nil).request)
        state.accept(activation, binding: binding)
        XCTAssertFalse(state.rejectDuringReplacement(generation: 9, code: "openvpn_profile_rejected"))
        XCTAssertNotNil(state.cache)
    }

    func testOpenVpnStopKeepsTheOutgoingProfileSeparateFromTheReconnectCache() throws {
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let old = openVpnActivation("previous")
        let running = openVpnActivation("running")
        let earlier = try XCTUnwrap(OpenVpnActivationArguments.decode(try XCTUnwrap(ArgumentMap(old.args))))
        let outgoing = try XCTUnwrap(OpenVpnActivationArguments.decode(try XCTUnwrap(ArgumentMap(running.args))))
        for clearCache in [false, true] {
            let record = RestoreRecord(directory: directory)
            var state = OpenVpnController.ReconnectState(record: record)
            state.accept(earlier, binding: binding)
            XCTAssertTrue(record.save(running))
            state.retire(generation: 12, arguments: outgoing)
            // A timed-out stop has not joined this worker. Dropping the
            // cache for a migration must not lose its eventual refusal.
            if clearCache { state.replace(with: nil) }
            state.joined(generation: 11)
            XCTAssertTrue(state.rejectDuringReplacement(generation: 12, code: "openvpn_profile_crypto_failed"))
            state.joined(generation: 12)
            XCTAssertNil(record.current(epoch: nil).request)
            XCTAssertEqual(state.cache?.arguments, clearCache ? nil : earlier)
            XCTAssertNil(state.rejection(for: binding))
            XCTAssertFalse(state.rejectDuringReplacement(generation: 12, code: "openvpn_profile_rejected"))
        }
    }

    func testAnOpenVpnStopWithoutARefusalLeavesItsProfileAvailable() throws {
        let record = RestoreRecord(directory: directory)
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let running = openVpnActivation("running")
        let map = try XCTUnwrap(ArgumentMap(running.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var state = OpenVpnController.ReconnectState(record: record)
        state.accept(activation, binding: binding)
        XCTAssertTrue(record.save(running))
        state.retire(generation: 9, arguments: activation)
        state.joined(generation: 9)
        XCTAssertFalse(state.rejectDuringReplacement(generation: 9, code: "openvpn_profile_rejected"))
        XCTAssertNil(state.rejection(for: binding))
        XCTAssertEqual(state.cache?.arguments, activation)
        XCTAssertEqual(record.current(epoch: nil).request?.id, running.id)
    }

    func testOpenVpnRevalidatesBothReplaySourcesAfterJoiningTheWorker() throws {
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let running = openVpnActivation("running")
        let runningMap = try XCTUnwrap(ArgumentMap(running.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(runningMap))
        for sameProfile in [false, true] {
            let record = RestoreRecord(directory: directory)
            let saved = sameProfile ? running : openVpnActivation("earlier")
            XCTAssertTrue(record.save(saved))
            var state = OpenVpnController.ReconnectState(record: record)
            state.accept(activation, binding: binding)
            let cache = try XCTUnwrap(state.cache)
            let read = try XCTUnwrap(record.current(epoch: nil).request)
            let readMap = try XCTUnwrap(ArgumentMap(read.args))
            var replay = try XCTUnwrap(OpenVpnActivationArguments.decode(readMap))
            replay.protection.ipv4Only.toggle()
            state.retire(generation: 9, arguments: activation)
            XCTAssertTrue(state.rejectDuringReplacement(generation: 9, code: "openvpn_profile_crypto_failed"))
            state.joined(generation: 9)

            var starts = 0
            for (source, arguments) in [(OpenVpnController.ReconnectState.Source.cache, cache.arguments),
                                        (.record, replay)] {
                if let error = state.rejectionBeforeStart(source, arguments: arguments, binding: binding) {
                    XCTAssertEqual(error.code, "openvpn_profile_crypto_failed")
                } else {
                    starts += 1
                }
            }
            XCTAssertEqual(starts, sameProfile ? 0 : 1)
            XCTAssertNil(state.rejectionBeforeStart(.activation, arguments: activation, binding: binding))
            state.accept(activation, binding: binding)
            XCTAssertNil(state.rejectionBeforeStart(.record, arguments: activation, binding: binding))
        }
    }

    func testOpenVpnRejectionSurvivesTwoUnavailableReadsAndPreservesADifferentProfile() throws {
        for sameProfile in [true, false] {
            var failures = 2
            let record = RestoreRecord(directory: directory, read: { path, limit in
                if failures > 0 {
                    failures -= 1
                    throw ExtensionStorage.ReadError.unavailable
                }
                return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
            })
            let stored = openVpnActivation("stored")
            XCTAssertTrue(record.save(stored))
            let refused = openVpnActivation(sameProfile ? "stored" : "another")
            let map = try XCTUnwrap(ArgumentMap(refused.args))
            var activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
            activation.protection.ipv4Only.toggle()
            var state = OpenVpnController.ReconnectState(record: record)
            state.reject(activation, code: "openvpn_profile_crypto_failed")
            record.discardRejectedOpenVpn()
            XCTAssertEqual(failures, 0)
            XCTAssertTrue(record.exists)
            let result = record.current(epoch: nil)
            if sameProfile {
                guard case .invalid = result else { XCTFail("Refused profile replayed"); return }
                XCTAssertFalse(record.exists)
            } else {
                XCTAssertEqual(result.request?.id, stored.id)
                XCTAssertTrue(record.exists)
            }
            // A confirmed new connection may re-authorize the same profile.
            state.accept(activation, binding: nil)
            XCTAssertTrue(record.save(refused))
            XCTAssertEqual(record.current(epoch: nil).request?.id, refused.id)
        }
    }

    func testConsecutiveOpenVpnRejectionsCannotDisplaceAnUnreadableRecordRefusal() throws {
        var failures = 5
        let record = RestoreRecord(directory: directory, read: { path, limit in
            if failures > 0 {
                failures -= 1
                throw ExtensionStorage.ReadError.unavailable
            }
            return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
        })
        let stored = openVpnActivation("stored")
        XCTAssertTrue(record.save(stored))
        var state = OpenVpnController.ReconnectState(record: record)
        for rejected in [stored, openVpnActivation("another")] {
            let map = try XCTUnwrap(ArgumentMap(rejected.args))
            let profile = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
            state.reject(profile, code: "openvpn_profile_rejected")
            record.discardRejectedOpenVpn()
        }
        guard case .unavailable = record.current(epoch: nil) else { XCTFail("Read should be retried"); return }
        guard case .invalid = record.current(epoch: nil) else { XCTFail("Refused profile replayed"); return }
        XCTAssertFalse(record.exists)
    }

    private let marker = "com.fuzevpn.app.openvpn-refusals"

    func testOpenVpnStopFlushesAQueuedRefusalBeforeTheNextProviderStarts() throws {
        try checkOpenVpnStop(unreadable: false)
    }

    func testOpenVpnStopMarksAnUnreadableRecordBeforeTheNextProviderStarts() throws {
        try checkOpenVpnStop(unreadable: true)
    }

    private func checkOpenVpnStop(unreadable: Bool) throws {
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        let running = openVpnActivation("running")
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(try XCTUnwrap(ArgumentMap(running.args))))
        let wireGuard = TunnelRequest(method: "wireguard.connect", secret: .object(["binding": openVpnBinding]))
        for stored in [running, openVpnActivation("other"), wireGuard] {
            for afterSeal in [false, true] {
                let session = RestoreSession(directory: directory)
                var reads = 0
                let first = RestoreRecord(directory: directory, session: session, read: { path, limit in
                    reads += 1
                    if unreadable { throw ExtensionStorage.ReadError.unavailable }
                    return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
                })
                let ledger = SessionLedger(directory: directory, session: session)
                first.reopen()
                ledger.markRunning()
                var saved = stored
                saved.epoch = "active"
                XCTAssertTrue(first.save(saved))

                var state = OpenVpnController.ReconnectState(record: first)
                state.accept(activation, binding: binding)
                state.replace(with: nil) // suspendForMigration
                state.retire(generation: 9, arguments: activation)
                if afterSeal { first.seal() }
                XCTAssertTrue(state.rejectDuringReplacement(generation: 9, code: "openvpn_profile_crypto_failed"))
                // The serial queue is still waiting for the standby settings.
                let queue = DispatchQueue(label: "test.openvpn.shutdown")
                queue.suspend()
                queue.async { first.discardRejectedOpenVpn() }
                state.joined(generation: 9)
                if !afterSeal { first.seal() }
                ledger.seal(afterSeal ? .other : .session, released: false)
                first.finishStop(released: false)
                XCTAssertEqual(reads, unreadable ? 2 : 1)
                if unreadable { XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), 32) }

                let successor = RestoreSession(directory: directory)
                var delayRead = unreadable
                let next = RestoreRecord(directory: directory, session: successor, read: { path, limit in
                    if delayRead {
                        delayRead = false
                        throw ExtensionStorage.ReadError.unavailable
                    }
                    return try ExtensionStorage.readRegularFile(path, maximumBytes: limit)
                })
                let nextLedger = SessionLedger(directory: directory, session: successor)
                next.reopen()
                queue.resume()
                queue.sync {}
                XCTAssertTrue(session.isSuperseded)
                if unreadable {
                    guard case .unavailable = next.current(epoch: "active", user: binding.user) else {
                        XCTFail("First read should be retried")
                        return
                    }
                    XCTAssertTrue(next.exists)
                }
                let current = next.current(epoch: "active", user: binding.user)
                let refused = stored.id == running.id
                XCTAssertEqual(current.request?.id, refused ? nil : stored.id)
                XCTAssertEqual(next.exists, !refused)
                XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), -1)
                XCTAssertEqual(RestorePolicy.onDemandStart(
                    previous: nextLedger.load(), boot: BootSession.current(), released: false,
                    killSwitch: true, hasRecord: next.exists), refused ? .standby : .replay)
            }
        }
    }

    func testFinalOpenVpnCleanupHonoursAReleaseAndALaterSuccessfulImport() throws {
        let first = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
        let running = openVpnActivation("running")
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(try XCTUnwrap(ArgumentMap(running.args))))
        first.reopen()
        XCTAssertTrue(first.save(running))
        first.rejectOpenVpn(activation)
        first.acceptOpenVpn(activation)
        first.seal()
        first.finishStop(released: false)
        XCTAssertEqual(first.current(epoch: nil).request?.id, running.id)
        let next = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
        next.reopen()
        XCTAssertTrue(next.save(running))
        first.rejectOpenVpn(activation)
        first.finishStop(released: false)
        first.finishStop(released: true)
        XCTAssertEqual(next.current(epoch: nil).request?.id, running.id)
        next.seal()
        next.finishStop(released: true)
        XCTAssertFalse(next.exists)
    }

    private func refuseWhileUnreadable(_ request: TunnelRequest, saving stored: TunnelRequest? = nil) throws
        -> RestoreRecord {
        var failures = 0
        let record = RestoreRecord(directory: directory, session: RestoreSession(directory: directory),
                                   read: { _, _ in
            failures += 1
            throw ExtensionStorage.ReadError.unavailable
        })
        record.reopen()
        if let stored = stored { XCTAssertTrue(record.save(stored)) }
        let map = try XCTUnwrap(ArgumentMap(request.args))
        let profile = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var state = OpenVpnController.ReconnectState(record: record)
        state.reject(profile, code: "openvpn_profile_rejected")
        record.discardRejectedOpenVpn()
        XCTAssertEqual(failures, 2)
        XCTAssertTrue(record.exists)
        record.seal()
        return record
    }

    func testAnOpenVpnRefusalSurvivesAProviderRestartWhileTheRecordIsUnreadable() throws {
        let rejected = openVpnActivation("refused")
        for stored in [rejected, openVpnActivation("other"), request()] {
            _ = try refuseWhileUnreadable(rejected, saving: stored)
            XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), 32)
            let next = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
            next.reopen()
            XCTAssertEqual(next.load()?.id, stored.id)
            let result = next.current(epoch: nil)
            if stored.id == rejected.id {
                guard case .invalid = result else { XCTFail("Refused profile replayed after restart"); return }
                XCTAssertFalse(next.exists)
            } else {
                XCTAssertEqual(result.request?.id, stored.id)
                XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), -1)
                XCTAssertEqual(next.current(epoch: nil).request?.id, stored.id)
            }
        }
    }

    func testRepeatedOpenVpnRefusalsDuringStorageFailureSurviveSeparateProviderLifetimes() throws {
        let rejected = openVpnActivation("first")
        _ = try refuseWhileUnreadable(rejected, saving: rejected)
        _ = try refuseWhileUnreadable(openVpnActivation("second"))
        _ = try refuseWhileUnreadable(rejected)
        XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), 64)
        let next = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
        next.reopen()
        guard case .invalid = next.current(epoch: nil) else { XCTFail("Previous refusal lost"); return }
        XCTAssertFalse(next.exists)
    }

    func testReplacingTheSameOpenVpnRecordDoesNotInheritAnOlderRefusal() throws {
        let activation = openVpnActivation("same")
        let previous = try refuseWhileUnreadable(activation, saving: activation)
        let next = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
        next.reopen()
        // A new successful import may reuse every byte, including the ID.
        XCTAssertTrue(next.save(activation))
        previous.discardRejectedOpenVpn()
        XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), -1)
        // Reusing the old provider must not reattach its in-memory refusal.
        previous.reopen()
        previous.discardRejectedOpenVpn()
        XCTAssertEqual(getxattr(recordPath, marker, nil, 0, 0, XATTR_NOFOLLOW), -1)
        let restarted = RestoreRecord(directory: directory, session: RestoreSession(directory: directory))
        restarted.reopen()
        XCTAssertEqual(restarted.current(epoch: nil).request?.id, activation.id)
    }

    func testAnInvalidOpenVpnMarkerDefersReplayUntilAConfirmedNewWrite() throws {
        let activation = openVpnActivation("same")
        let record = RestoreRecord(directory: directory)
        XCTAssertTrue(record.save(activation))
        var incomplete: UInt8 = 0
        XCTAssertEqual(setxattr(recordPath, marker, &incomplete, 1, 0, XATTR_NOFOLLOW), 0)
        guard case .unavailable = record.current(epoch: nil) else { XCTFail("Marker ignored"); return }
        XCTAssertTrue(record.exists)
        XCTAssertTrue(record.save(activation))
        XCTAssertEqual(record.current(epoch: nil).request?.id, activation.id)
    }

    func testOpenVpnRejectionKeepsDistinctFlagsAndListBoundaries() throws {
        let record = RestoreRecord(directory: directory)
        let stored = openVpnActivation("same-certificate")
        XCTAssertTrue(record.save(stored))
        let map = try XCTUnwrap(ArgumentMap(stored.args))
        let activation = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        var differentFlag = activation
        differentFlag.remoteCertTlsServer.toggle()
        var differentLists = activation
        differentLists.allowedIps = differentLists.addresses
        differentLists.addresses = []
        var state = OpenVpnController.ReconnectState(record: record)
        for different in [differentFlag, differentLists] {
            XCTAssertFalse(activation.sameProfile(as: different))
            state.reject(different, code: "openvpn_profile_rejected")
            record.discardRejectedOpenVpn()
            XCTAssertEqual(record.current(epoch: nil).request?.id, stored.id)
        }
    }

    func testOpenVpnPushRejectionOnlyInvalidatesTheRefusedActivation() throws {
        let record = RestoreRecord(directory: directory)
        let previous = openVpnActivation("previous")
        let token = UUID().uuidString
        let pending = openVpnActivation("candidate", token: token)
        let map = try XCTUnwrap(ArgumentMap(pending.args))
        var refused = try XCTUnwrap(OpenVpnActivationArguments.decode(map))
        let binding = try XCTUnwrap(OpenVpnIdentityBinding(openVpnBinding))
        var state = OpenVpnController.ReconnectState()
        state.replace(with: .init(arguments: refused, binding: binding))
        refused.protection.ipv4Only.toggle()
        state.reject(refused, code: "openvpn_transport_failed")
        XCTAssertNotNil(state.cache)
        var other = refused
        other.endpoint = "192.0.2.2"
        state.reject(other, code: "openvpn_profile_crypto_failed")
        XCTAssertNotNil(state.cache)
        state.reject(refused, code: "openvpn_profile_crypto_failed")
        XCTAssertNil(state.cache)
        XCTAssertEqual(state.cacheMiss(for: binding)?.code, "openvpn_profile_crypto_failed")
        var newAccount = binding
        newAccount.account = "new"
        XCTAssertNil(state.cacheMiss(for: newAccount))
        XCTAssertNil(state.cacheMiss(for: binding))
        state.replace(with: .init(arguments: refused, binding: binding))
        state.reject(refused, code: "openvpn_profile_rejected")
        state.replace(with: .init(arguments: other, binding: binding))
        XCTAssertEqual(state.cache?.arguments.endpoint, other.endpoint)

        XCTAssertTrue(record.save(previous))
        XCTAssertTrue(record.stage(pending))
        state = OpenVpnController.ReconnectState(record: record)
        state.reject(refused, code: "openvpn_profile_crypto_failed")
        record.discardRejectedOpenVpn()
        XCTAssertFalse(record.commit(token: token, epoch: nil))
        XCTAssertEqual(record.load()?.id, previous.id)

        XCTAssertTrue(record.stage(pending))
        state.reject(refused, code: "openvpn_transport_failed")
        record.discardRejectedOpenVpn()
        XCTAssertTrue(record.commit(token: token, epoch: nil))
        state.reject(refused, code: "openvpn_client_halted")
        record.discardRejectedOpenVpn()
        XCTAssertEqual(record.load()?.id, pending.id)
        let replacement = openVpnActivation("replacement", token: token)
        XCTAssertTrue(record.stage(replacement))
        let failedBytes = try Data(contentsOf: URL(fileURLWithPath: recordPath))
        state.reject(refused, code: "openvpn_profile_crypto_failed")
        record.discardRejectedOpenVpn()
        XCTAssertFalse(record.exists)
        // Simulate a filesystem that presents the invalidated file again.
        try write(failedBytes, to: recordPath)
        XCTAssertNil(record.current(epoch: nil).request)
        XCTAssertTrue(record.commit(token: token, epoch: nil))
        XCTAssertEqual(record.load()?.id, replacement.id)
    }
}
