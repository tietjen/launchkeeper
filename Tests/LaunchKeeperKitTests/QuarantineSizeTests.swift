import XCTest
@testable import LaunchKeeperKit

/// V0.16: what a quarantine entry takes up, and when it is suggested for deletion.
final class QuarantineSizeTests: XCTestCase {
    private var root = ""

    override func setUpWithError() throws {
        root = NSTemporaryDirectory() + "lk-size-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
    }

    override func tearDown() {
        chmod(root + "/locked", 0o700)
        try? FileManager.default.removeItem(atPath: root)
    }

    private func write(_ relative: String, bytes: Int) throws {
        let path = root + "/" + relative
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                withIntermediateDirectories: true)
        try Data(repeating: 0x41, count: bytes).write(to: URL(fileURLWithPath: path))
    }

    private func manifest(_ name: String, createdAt: String, status: String = "applied-ok") -> QuarantineManifest {
        QuarantineManifest(name: name, kind: "remove", createdAt: createdAt, toolVersion: "0.16.0",
                           packageIdentifier: nil, version: nil, moves: [], receiptCopies: [], forgot: false,
                           status: status, notes: [])
    }

    func testCountsFilesAndAllocatedBytes() throws {
        try write("a/one.bin", bytes: 100_000)
        try write("a/b/two.bin", bytes: 50_000)
        let size = DiskUsage.measure(root)
        XCTAssertTrue(size.complete)
        XCTAssertEqual(size.files, 2)
        // Allocated blocks: at least the contents, and not wildly more.
        XCTAssertGreaterThanOrEqual(size.bytes, 150_000)
        XCTAssertLessThan(size.bytes, 400_000)
    }

    func testALinkIsCountedButNeverFollowed() throws {
        let outside = root + "-outside"
        try FileManager.default.createDirectory(atPath: outside, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: outside) }
        try Data(repeating: 1, count: 5_000_000).write(to: URL(fileURLWithPath: outside + "/big.bin"))
        try write("entry/small.bin", bytes: 10)
        try FileManager.default.createSymbolicLink(atPath: root + "/entry/link", withDestinationPath: outside)
        let size = DiskUsage.measure(root + "/entry")
        XCTAssertTrue(size.complete)
        XCTAssertEqual(size.files, 2, "the file and the link itself")
        XCTAssertLessThan(size.bytes, 1_000_000, "nothing behind the link is counted")
    }

    func testALinkInPlaceOfTheEntryIsNotMeasured() throws {
        try write("real/file.bin", bytes: 10_000)
        try FileManager.default.createSymbolicLink(atPath: root + "/alias", withDestinationPath: root + "/real")
        let size = DiskUsage.measure(root + "/alias")
        XCTAssertEqual(size, EntrySize(bytes: 0, files: 0, complete: false))
    }

    func testHardLinksCountOnce() throws {
        try write("d/original.bin", bytes: 200_000)
        try FileManager.default.linkItem(atPath: root + "/d/original.bin", toPath: root + "/d/second-name.bin")
        let size = DiskUsage.measure(root + "/d")
        XCTAssertEqual(size.files, 1)
        XCTAssertLessThan(size.bytes, 400_000)
    }

    func testUnreadableFolderMakesItALowerBound() throws {
        try XCTSkipIf(geteuid() == 0, "root reads everything")
        try write("open.bin", bytes: 1000)
        try write("locked/hidden.bin", bytes: 1000)
        chmod(root + "/locked", 0o000)
        let size = DiskUsage.measure(root)
        XCTAssertFalse(size.complete)
        XCTAssertEqual(size.files, 1)
    }

    func testNodeLimitStopsAsLowerBound() throws {
        for index in 0..<20 { try write("many/\(index).bin", bytes: 10) }
        let size = DiskUsage.measure(root, nodeLimit: 5)
        XCTAssertFalse(size.complete)
        XCTAssertLessThan(size.files, 20)
    }

    func testAbsurdBlockCountsNeverTrap() {
        var size = EntrySize.zero
        size.add(blocks: -5)
        XCTAssertEqual(size, .zero, "a negative count is nothing")
        size.add(blocks: 8)
        XCTAssertEqual(size.bytes, 4096)
        size.add(blocks: .max)
        XCTAssertEqual(size.bytes, 4096)
        XCTAssertFalse(size.complete, "what cannot be counted makes it a lower bound")
        let huge = EntrySize(bytes: .max - 1, files: .max, complete: true) + EntrySize(bytes: 10, files: 1, complete: true)
        XCTAssertEqual(huge, EntrySize(bytes: .max, files: .max, complete: false))
    }

    func testAPassedDeadlineStopsAsLowerBound() throws {
        for index in 0..<600 { try write("late/\(index).bin", bytes: 1) }
        let size = DiskUsage.measure(root, deadline: Date(timeIntervalSinceNow: -1))
        XCTAssertFalse(size.complete)
        XCTAssertLessThan(size.files, 600)
        let store = QuarantineStore(root: root)
        XCTAssertNil(store.write(manifest("2026-09-01-100000Z-remove-x", createdAt: "2026-09-01T10:00:00Z")))
        XCTAssertEqual(store.sizes(deadline: Date(timeIntervalSinceNow: -1)),
                       ["2026-09-01-100000Z-remove-x": EntrySize(bytes: 0, files: 0, complete: false)])
    }

    func testMissingPathIsZeroAndIncomplete() {
        XCTAssertEqual(DiskUsage.measure(root + "/nothing-here"), EntrySize(bytes: 0, files: 0, complete: false))
    }

    func testSumIsALowerBoundAsSoonAsOnePartIs() {
        let sum = EntrySize(bytes: 10, files: 1, complete: true) + EntrySize(bytes: 5, files: 2, complete: false)
        XCTAssertEqual(sum, EntrySize(bytes: 15, files: 3, complete: false))
    }

    func testStoreMeasuresAnEntryAndRefusesAPathAsName() throws {
        let store = QuarantineStore(root: root)
        let entry = manifest("2026-09-01-100000Z-remove-x", createdAt: "2026-09-01T10:00:00Z")
        XCTAssertNil(store.write(entry))
        try write(entry.name + "/files/Library/x.plist", bytes: 3000)
        let size = try XCTUnwrap(store.size(of: entry.name))
        XCTAssertTrue(size.complete)
        XCTAssertEqual(size.files, 2, "the moved file and the manifest")
        XCTAssertNil(store.size(of: "../" + entry.name))
        XCTAssertEqual(store.sizes().keys.sorted(), [entry.name])
    }

    func testAgeAndDue() throws {
        let now = try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-15T12:00:00Z"))
        let old = manifest("2026-09-01-100000Z-remove-x", createdAt: "2026-09-01T10:00:00Z")
        XCTAssertEqual(old.ageInDays(now: now), 105)
        XCTAssertTrue(old.isDue(afterDays: 90, now: now))
        XCTAssertTrue(old.isDue(afterDays: 105, now: now))
        XCTAssertFalse(old.isDue(afterDays: 106, now: now))
        XCTAssertFalse(old.isDue(afterDays: 0, now: now), "0 switches the suggestion off")
        XCTAssertFalse(manifest(old.name, createdAt: old.createdAt, status: "planned").isDue(afterDays: 90, now: now))
        XCTAssertFalse(manifest(old.name, createdAt: old.createdAt, status: "restored").isDue(afterDays: 90, now: now))
        XCTAssertTrue(manifest(old.name, createdAt: old.createdAt, status: "applied-fail(1)").isDue(afterDays: 90, now: now))
    }

    func testDateFallsBackToTheNameAndDoubtSuggestsNothing() throws {
        let now = try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-15T12:00:00Z"))
        let named = manifest("2026-09-01-100000Z-remove-x", createdAt: "garbage")
        XCTAssertEqual(named.ageInDays(now: now), 105)
        let undated = manifest("no-date-here", createdAt: "garbage")
        XCTAssertNil(undated.created)
        XCTAssertFalse(undated.isDue(afterDays: 1, now: now))
        // A date in the future is age 0, never negative.
        XCTAssertEqual(manifest("x", createdAt: "2027-01-01T00:00:00Z").ageInDays(now: now), 0)
    }

    func testExpirySettingDefaultsRoundTripsAndStaysPrivate() throws {
        var expiry = QuarantineExpiry(home: root)
        XCTAssertEqual(expiry.suggestAfterDays, 90)
        XCTAssertNil(expiry.setSuggestAfterDays(30))
        XCTAssertEqual(expiry.suggestAfterDays, 30)
        XCTAssertNil(expiry.setSuggestAfterDays(0))
        XCTAssertEqual(expiry.suggestAfterDays, 0)
        var info = stat()
        XCTAssertEqual(lstat(expiry.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        XCTAssertNotNil(expiry.setSuggestAfterDays(-1))
        XCTAssertNotNil(expiry.setSuggestAfterDays(QuarantineExpiry.maximumDays + 1))
        XCTAssertEqual(expiry.suggestAfterDays, 0, "a refused value changes nothing")
        try Data("{broken".utf8).write(to: URL(fileURLWithPath: expiry.path))
        XCTAssertEqual(expiry.suggestAfterDays, 90, "unreadable falls back to the default")
        expiry.euid = { 0 }
        XCTAssertNotNil(expiry.setSuggestAfterDays(10), "root writes nothing into a home")
    }

    func testSettingIsNotWrittenThroughALink() throws {
        let expiry = QuarantineExpiry(home: root)
        let victim = root + "/victim.txt"
        try Data("keep me".utf8).write(to: URL(fileURLWithPath: victim))
        try FileManager.default.createDirectory(atPath: (expiry.path as NSString).deletingLastPathComponent,
                                                withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: expiry.path, withDestinationPath: victim)
        XCTAssertEqual(expiry.suggestAfterDays, 90, "a link is not read")
        XCTAssertNil(expiry.setSuggestAfterDays(7))
        XCTAssertEqual(try String(contentsOfFile: victim, encoding: .utf8), "keep me")
        XCTAssertEqual(expiry.suggestAfterDays, 7)
    }
}
