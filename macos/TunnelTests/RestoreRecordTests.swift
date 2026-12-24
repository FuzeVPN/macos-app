// SPDX-License-Identifier: MPL-2.0
//
// The restore record and the session ledger on disk (RestoreRecord,
// SessionLedger): when they are written, kept, refused and deleted.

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
}
